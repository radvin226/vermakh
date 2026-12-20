const $ = (id) => document.getElementById(id);
const API_BASE = (window.WORMAKH_API_BASE || "").replace(/\/$/, "");
function wsBase(){const u=new URL(API_BASE || window.location.origin);return `${u.protocol === "https:" ? "wss" : "ws"}://${u.host}`}
let token = localStorage.getItem("wormakh_token") || "";
let me = null, chats = [], users = [], activeChat = null, chatSocket = null, selectedUser = null;
let voiceSocket = null, localStream = null, peers = new Map(), voiceRoomId = null;
let presenceSocket = null, presenceReadyPromise = null;
let currentCall = null, callMediaSocket = null, callLocalStream = null, callPeerConnection = null;
let pendingIceCandidates = [], callTimeout = null, replyTarget = null, courtData = null;
let latestMsgId = 0, lastReadSent = 0, onlineIds = new Set();
let lastChannelChat = null;
const botCommandCache = new Map();
const messageCache = new Map();
let gcSocket = null, gcStream = null, gcChatId = null;
const gcPeers = new Map(), gcInfo = new Map();

function notifyUser(title,body){
  if(me?.settings?.notifications===false)return;
  if("Notification" in window && Notification.permission==="granted" && document.hidden){
    try{new Notification(title,{body,icon:"/icon.svg"})}catch(e){}
  }
}
function toast(message){const el=$("toast");el.textContent=message;el.style.display="block";clearTimeout(toast.timer);toast.timer=setTimeout(()=>el.style.display="none",2800)}
async function api(path, options={}) {
  const headers = options.headers || {};
  if(token) headers.Authorization = `Bearer ${token}`;
  if(options.body && !(options.body instanceof FormData)) headers["Content-Type"]="application/json";
  const res=await fetch(`${API_BASE}${path}`,{...options,headers});
  const data=await res.json().catch(()=>({}));
  if(!res.ok) throw new Error(data.detail || "خطا در ارتباط با سرور");
  return data;
}
const E2EE_DB_NAME = "wormakh-e2ee-v1";
let e2eeIdentity = null;
const e2eePublicCache = new Map();
function openE2EEDB(){
  return new Promise((resolve,reject)=>{
    const req=indexedDB.open(E2EE_DB_NAME,1);
    req.onupgradeneeded=()=>{if(!req.result.objectStoreNames.contains("identity"))req.result.createObjectStore("identity")};
    req.onsuccess=()=>resolve(req.result);req.onerror=()=>reject(req.error||new Error("ذخیره‌سازی امن کلید در دسترس نیست."));
  });
}
async function e2eeStoreGet(key){const db=await openE2EEDB();return new Promise((resolve,reject)=>{const tx=db.transaction("identity","readonly");const r=tx.objectStore("identity").get(key);r.onsuccess=()=>resolve(r.result||null);r.onerror=()=>reject(r.error);tx.oncomplete=()=>db.close()})}
async function e2eeStoreSet(key,value){const db=await openE2EEDB();return new Promise((resolve,reject)=>{const tx=db.transaction("identity","readwrite");tx.objectStore("identity").put(value,key);tx.oncomplete=()=>{db.close();resolve()};tx.onerror=()=>{db.close();reject(tx.error)}})}
function bytesToB64(data){const bytes=data instanceof Uint8Array?data:new Uint8Array(data);let raw="";for(let i=0;i<bytes.length;i+=0x8000)raw+=String.fromCharCode(...bytes.subarray(i,i+0x8000));return btoa(raw)}
function b64ToBytes(value){const raw=atob(value);const out=new Uint8Array(raw.length);for(let i=0;i<raw.length;i++)out[i]=raw.charCodeAt(i);return out}
async function ensureE2EEIdentity(){
  if(e2eeIdentity)return e2eeIdentity;
  if(!window.crypto?.subtle||!window.indexedDB)throw new Error("مرورگر شما ذخیره‌سازی کلید رمزنگاری را پشتیبانی نمی‌کند.");
  const storageKey=`user-${me.id}`;
  let saved=await e2eeStoreGet(storageKey);
  if(!saved?.privateKey||!saved?.publicJwk){
    const algorithm={name:"RSA-OAEP",modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:"SHA-256"};
    const pair=await crypto.subtle.generateKey(algorithm,true,["encrypt","decrypt"]);
    const privateJwk=await crypto.subtle.exportKey("jwk",pair.privateKey);
    const publicJwk=await crypto.subtle.exportKey("jwk",pair.publicKey);
    const privateKey=await crypto.subtle.importKey("jwk",privateJwk,algorithm,false,["decrypt"]);
    const digest=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(JSON.stringify(publicJwk)));
    saved={privateKey,publicJwk,fingerprint:[...new Uint8Array(digest)].map(x=>x.toString(16).padStart(2,"0")).join("").slice(0,32)};
    await e2eeStoreSet(storageKey,saved);
  }
  await api("/api/e2ee/key",{method:"PUT",body:JSON.stringify({public_jwk:saved.publicJwk,fingerprint:saved.fingerprint})});
  e2eeIdentity=saved;
  return saved;
}
async function chatEncryptionKeys(chatId){
  const data=await api(`/api/chats/${chatId}/e2ee/keys`);
  const map=new Map();
  for(const item of (data.keys||[])){
    if(!e2eePublicCache.has(item.user_id)){
      const key=await crypto.subtle.importKey("jwk",item.public_jwk,{name:"RSA-OAEP",hash:"SHA-256"},true,["encrypt"]);
      e2eePublicCache.set(item.user_id,key);
    }
    map.set(item.user_id,e2eePublicCache.get(item.user_id));
  }
  return {members:data.members||[],keys:map};
}
async function encryptBodyForChat(chatId,plainText){
  await ensureE2EEIdentity();
  const {members,keys}=await chatEncryptionKeys(chatId);
  const missing=members.filter(id=>!keys.has(id));
  if(missing.length)throw new Error(`کلید رمزنگاری ${missing.length} عضو هنوز ثبت نشده؛ از اعضا بخواهید یک بار وارد نسخه جدید شوند.`);
  const aes=await crypto.subtle.generateKey({name:"AES-GCM",length:256},true,["encrypt","decrypt"]);
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const cipher=await crypto.subtle.encrypt({name:"AES-GCM",iv},aes,new TextEncoder().encode(plainText));
  const raw=await crypto.subtle.exportKey("raw",aes);
  const wrapped={};
  for(const id of members){wrapped[String(id)]=bytesToB64(await crypto.subtle.encrypt({name:"RSA-OAEP"},keys.get(id),raw))}
  const envelope={v:1,iv:bytesToB64(iv),ciphertext:bytesToB64(cipher),keys:wrapped};
  return "E2EE1:"+bytesToB64(new TextEncoder().encode(JSON.stringify(envelope)));
}
async function decryptMessageBody(msg){
  if(!msg?.body?.startsWith("E2EE1:"))return msg;
  try{
    await ensureE2EEIdentity();
    const envelope=JSON.parse(new TextDecoder().decode(b64ToBytes(msg.body.slice(6))));
    const wrapped=envelope.keys?.[String(me.id)];
    if(!wrapped)throw new Error("این پیام برای کلید این حساب رمزگذاری نشده است.");
    const raw=await crypto.subtle.decrypt({name:"RSA-OAEP"},e2eeIdentity.privateKey,b64ToBytes(wrapped));
    const aes=await crypto.subtle.importKey("raw",raw,{name:"AES-GCM"},false,["decrypt"]);
    const plain=await crypto.subtle.decrypt({name:"AES-GCM",iv:b64ToBytes(envelope.iv)},aes,b64ToBytes(envelope.ciphertext));
    msg.body=new TextDecoder().decode(plain);msg.encrypted=true;
  }catch(err){msg.body="🔒 این پیام در این دستگاه قابل رمزگشایی نیست.";msg.encrypted=true;msg.decrypt_error=err.message}
  return msg;
}
function initials(name){return (name||"W").trim().slice(0,1).toUpperCase()}
function avatarHtml(user,cls="avatar"){if(user?.avatar_url)return `<div class="${cls}"><img src="${user.avatar_url}" alt=""></div>`;return `<div class="${cls}">${escapeHtml(initials(user?.display_name||user?.username))}</div>`}
function escapeHtml(value){return String(value??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function verified(user){return user?.verified?'<span class="verified-badge" title="حساب تأییدشده" aria-label="حساب تأییدشده"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="11" fill="currentColor"/><path d="m6.8 12.2 3.2 3.1 7.3-7.1" fill="none" stroke="#fff" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg></span>':""}
function rankChip(user){const r=user?.rank;return r?`<span class="rank-pill" title="مقام ${escapeHtml(r.title)}">${escapeHtml(r.insignia)} ${escapeHtml(r.title)}</span>`:""}
function isAdmin(){return !!me?.is_admin}

async function startApp(){
  try{
    me=await api("/api/me");
    try{await ensureE2EEIdentity()}catch(e){console.warn("E2EE identity not ready",e)}
    $("auth").classList.add("hidden");$("app").classList.remove("hidden");
    $("adminNav").classList.toggle("hidden",!isAdmin());
    await refreshData();
    connectPresence().catch(()=>toast("اتصال اعلان و تماس برقرار نشد."));
    if("Notification" in window && Notification.permission==="granted")enablePush().catch(()=>{});
    const general=chats.find(c=>c.kind==="group"&&c.original_name==="اتاق چت عمومی")||chats[0];
    if(general) await selectChat(general.id);
    renderSelf();
  }catch(e){token="";localStorage.removeItem("wormakh_token");$("auth").classList.remove("hidden");$("app").classList.add("hidden")}
}
async function refreshData(){
  [chats,users]=await Promise.all([api("/api/chats"),api("/api/users")]);
  renderChats();renderUsers();
}
function renderChats(){
  const target=$("chatItems");target.innerHTML="";
  const sorted=[...chats].sort((a,b)=>(b.pinned-a.pinned)||(a.id-b.id));
  sorted.forEach(chat=>{
    const row=document.createElement("button");row.className="chat-row"+(activeChat?.id===chat.id?" selected":"");
    const symbol=chat.kind==="channel"?"◈":chat.kind==="direct"?"◉":chat.kind==="court"?"⚖":"♧";
    const badge=chat.unread?`<span class="unread${chat.muted?" muted-u":""}">${chat.unread>99?"99+":chat.unread}</span>`:"";
    row.innerHTML=`<div class="avatar">${symbol}</div><div class="row-main"><b>${chat.pinned?"📌 ":""}${escapeHtml(chat.name)}${chat.muted?" 🔕":""}</b><small>${escapeHtml(chat.last_message||chat.description||"هنوز پیامی نیست")}</small></div>${badge}`;
    row.onclick=()=>selectChat(chat.id);target.appendChild(row);
  });
}
function renderUsers(source=users){
  const target=$("userItems");target.innerHTML="";
  source.filter(u=>u.id!==me?.id).forEach(user=>{
    const row=document.createElement("div");row.className="user-row";row.tabIndex=0;row.setAttribute("role","button");
    const online=onlineIds.has(user.id);
    const status=online?"آنلاین":(user.last_seen?`آخرین بازدید ${formatSeen(user.last_seen)}`:(user.tag||"کاربر ورماخ‌رسان"));
    const identity=`${user.is_bot?"🤖 بات":"کاربر"} · @${user.username||""} · شناسه: ${user.id}`;
    const callButton=user.is_bot?"":`<button class="call-user-btn" title="تماس با ${escapeHtml(user.display_name)}" aria-label="تماس صوتی">☎</button>`;
    row.innerHTML=`<div class="avatar-wrap">${avatarHtml(user)}<span class="status-dot${online?" on":""}"></span></div><div class="row-main"><b>${escapeHtml(user.display_name)} ${user.is_bot?'<span class="bot-tag">بات</span>':""} ${verified(user)}</b><small class="user-identity">${escapeHtml(identity)}</small><small>${escapeHtml(status)}</small>${rankChip(user)}</div>${callButton}`;
    row.onclick=()=>openDm(user.username);
    row.onkeydown=e=>{if(e.key==="Enter")openDm(user.username)};
    row.querySelector(".call-user-btn")?.addEventListener("click",e=>{e.stopPropagation();chooseCallMode(user)});
    target.appendChild(row);
  });
}
function renderSelf(){
  $("detailAvatar").innerHTML=me.avatar_url?`<img src="${me.avatar_url}">`:escapeHtml(initials(me.display_name));
  $("detailName").innerHTML=`${escapeHtml(me.display_name)} ${verified(me)}`;
  $("detailTag").textContent=[me.rank?`${me.rank.insignia} ${me.rank.title}`:"",me.tag||"کاربر ورماخ‌رسان"].filter(Boolean).join(" · ");
  $("detailBio").textContent=me.bio||"هنوز بیوگرافی ثبت نشده است.";
}
function directPeer(chat){return users.find(u=>u.display_name===chat.name||u.username===chat.name)}
function kindLabel(kind){return kind==="channel"?"کانال":kind==="direct"?"گفت‌وگوی خصوصی":kind==="court"?"دادگاه":"گروه"}
function formatSeen(iso){
  const d=new Date(iso);
  if(Number.isNaN(d.getTime()))return "";
  if(Date.now()-d<60000)return "هم‌اکنون";
  return d.toLocaleString("fa-IR",{hour:"2-digit",minute:"2-digit",day:"numeric",month:"short"});
}
function presenceText(user){
  if(onlineIds.has(user.id))return "آنلاین";
  return user.last_seen?`آخرین بازدید ${formatSeen(user.last_seen)}`:"آفلاین";
}
function renderSubtitle(){
  const chat=activeChat;if(!chat)return;
  const sub=$("chatSubtitle");
  if(chat.kind==="direct"){const other=directPeer(chat);sub.textContent=other?presenceText(other):"گفت‌وگوی خصوصی";return}
  sub.textContent=chat.original_name==="اتاق چت عمومی"?`${chat.members} عضو · اتاق ویس‌کال همیشه در دسترس`:`${chat.members} عضو · ${kindLabel(chat.kind)}`;
}
const REACTIONS=["👍","❤️","😂","😮","😢","🔥","🙏","👎"];
const outbox=new Map();
let chatWantedId=null,chatRetry=0,chatRetryTimer=null,chatPingTimer=null,typingTimer=null,lastTypingSent=0;
let loadingOlder=false,oldestId=0,recorder=null,recChunks=[];

function formatBody(text){
  let h=escapeHtml(text||"");
  h=h.replace(/`([^`\n]+)`/g,"<code>$1</code>");
  h=h.replace(/\*\*([^*\n]+)\*\*/g,"<b>$1</b>");
  h=h.replace(/@([A-Za-z0-9_]{3,40})/g,(m,u)=>`<span class="mention">@${u}</span>`);
  h=h.replace(/https?:\/\/[^\s<]+/g,raw=>{const clean=raw.replace(/[),.!?]+$/g,"");const tail=raw.slice(clean.length);return `<a class="msg-link" href="${clean}" target="_blank" rel="noopener noreferrer">${clean}</a>${tail}`});
  return h;
}
function attachmentHtml(a){
  if(!a)return "";
  const size=a.size>1048576?`${(a.size/1048576).toFixed(1)} مگابایت`:`${Math.max(1,Math.round((a.size||0)/1024))} کیلوبایت`;
  if(a.kind==="img")return `<a href="${escapeHtml(a.url)}" target="_blank" rel="noopener"><img class="att-img" src="${escapeHtml(a.url)}" alt="${escapeHtml(a.name)}" loading="lazy"></a>`;
  if(a.kind==="audio")return `<audio class="att-audio" controls preload="none" src="${escapeHtml(a.url)}"></audio>`;
  if(a.kind==="video")return `<video class="att-video" controls preload="metadata" src="${escapeHtml(a.url)}"></video>`;
  return `<a class="att-file" href="${escapeHtml(a.url)}" target="_blank" rel="noopener" download>📄 ${escapeHtml(a.name)} <small>${size}</small></a>`;
}
function kbHtml(markup){
  if(!markup?.inline_keyboard)return "";
  return `<div class="kb">${markup.inline_keyboard.map(row=>`<div class="kb-row">${row.map(b=>`<button class="kb-btn" data-kb-row="${escapeHtml(b.callback_data)}">${escapeHtml(b.text)}</button>`).join("")}</div>`).join("")}</div>`;
}
function reactionsHtml(msg){
  const chips=(msg.reactions||[]).map(r=>{
    const mineReaction=(r.users||[]).includes(me?.id);
    return `<button class="rx${mineReaction?" mine":""}" data-rx="${escapeHtml(r.emoji)}">${escapeHtml(r.emoji)} ${r.count}</button>`;
  }).join("");
  return `<div class="rx-row">${chips}<button class="rx-add" data-rx-add="1" title="واکنش">☺+</button></div>`;
}
function selectedNodeFor(id){return document.querySelector(`.message[data-id="${id}"]`)}

async function selectChat(id){
  const chat=(typeof id==="object"&&id)?id:(chats.find(c=>c.id===id)||await api("/api/chats").then(a=>a.find(c=>c.id===id)));
  if(!chat)return;
  if(chat.kind==="channel")lastChannelChat=chat;
  const chatId=chat.id;
  activeChat=chat;selectedUser=null;chat.unread=0;
  $("backToChannelBtn")?.classList.toggle("hidden",chat.kind!=="discussion"||!lastChannelChat);
  document.querySelector(".app").classList.add("chat-open");
  const other=chat.kind==="direct"?directPeer(chat):null;
  $("chatTitle").innerHTML=(chat.kind==="direct"&&other?`${escapeHtml(chat.name)} ${verified(other)}`:escapeHtml(chat.name))+(chat.e2ee_enabled?" 🔒":"");
  renderSubtitle();
  $("courtTools").classList.toggle("hidden",chat.kind!=="court");
  if(chat.kind==="court") loadCourtTools(chat.id);
  $("groupCallBtn").classList.toggle("hidden",chat.kind==="channel"||chat.kind==="discussion");
  $("chatAvatar").textContent=chat.kind==="channel"?"◈":chat.kind==="direct"?"◉":chat.kind==="discussion"?"💬":"♧";
  const botPeer=chat.kind==="direct"?directPeer(chat):null;
  $("botCommandsBtn")?.classList.toggle("hidden",!botPeer?.is_bot);
  $("searchBtn")?.classList.toggle("hidden",!!chat.e2ee_enabled);
  $("founderNotice").classList.toggle("hidden",!(other?.username==="Radvin"));
  $("messageList").innerHTML="";messageCache.clear();latestMsgId=0;lastReadSent=0;oldestId=0;
  $("typingLine").classList.add("hidden");
  renderPinBar();renderChats();
  const msgs=await api(`/api/chats/${chatId}/messages`);
  if(activeChat?.id!==chatId)return;
  const list=$("messageList");const frag=document.createDocumentFragment();
  for(const m of msgs){if(chat.e2ee_enabled)await decryptMessageBody(m);messageCache.set(m.id,m);latestMsgId=Math.max(latestMsgId,m.id);frag.appendChild(buildMessage(m))}
  oldestId=msgs[0]?.id||0;
  list.appendChild(frag);
  for(const item of outbox.values()){
    if(item.chat_id===id)list.appendChild(buildMessage({pending:true,client_id:item.client_id,body:item.body,sender:me,created_at:new Date().toISOString()}));
  }
  list.scrollTop=list.scrollHeight;
  connectChatSocket(chatId);
}

function buildMessage(msg){
  const sender=msg.sender||{};const mine=sender.id===me?.id;
  const node=document.createElement("div");
  node.className="message"+(mine?" mine":"")+(msg.deleted?" deleted":"")+(msg.pending?" pending":"");
  if(msg.pending){
    node.dataset.cid=msg.client_id;
    node.innerHTML=`<div class="sender">${escapeHtml(sender.display_name||"من")}</div><div class="message-body">${formatBody(msg.body)}</div><div class="time">⏳ در حال ارسال</div>`;
    return node;
  }
  node.dataset.id=msg.id;
  const time=msg.created_at?new Date(msg.created_at).toLocaleTimeString("fa-IR",{hour:"2-digit",minute:"2-digit"}):"";
  const senderName=`${escapeHtml(sender.display_name||sender.username||"کاربر")}${sender.is_bot?' <span class="bot-tag">🤖 ربات</span>':""}`;
  if(msg.deleted){
    node.innerHTML=`<div class="sender">${senderName}</div><div class="message-body muted-body">این پیام حذف شد.</div><div class="time">${time}</div>`;
    return node;
  }
  const reply=msg.reply_preview?`<div class="reply-preview">↪ ${escapeHtml(msg.reply_preview)}</div>`:"";
  const forwarded=msg.forwarded_from?`<div class="forwarded-label">↗ فوروارد شده از ${escapeHtml(msg.forwarded_from)}</div>`:"";
  const edited=msg.edited_at?`<span class="edited-tag">ویرایش‌شده</span>`:"";
  const ticks=mine?`<span class="ticks${msg.read_count>0?" seen":""}" title="${msg.read_count>0?"خوانده شد":"ارسال شد"}">${msg.read_count>0?"✓✓":"✓"}</span>`:"";
  const canManage=!!activeChat?.can_manage;
  const pinBtn=canManage?`<button data-pin="1">📌</button>`:"";
  const ownTools=mine?`<button data-edit="1">ویرایش</button><button data-delete="1">حذف</button>`:((isAdmin()||canManage)?`<button data-delete="1">حذف</button>`:"");
  const commentsBtn=activeChat?.kind==="channel"?`<button data-comments="1">💬 نظرات</button>`:"";
  const body=msg.body?`<div class="message-body">${formatBody(msg.body)}</div>`:"";
  node.innerHTML=`<div class="sender">${senderName} ${verified(sender)}</div>${forwarded}${reply}${attachmentHtml(msg.attachment)}${body}<div class="link-preview-slot"></div>${kbHtml(msg.reply_markup)}${reactionsHtml(msg)}<div class="message-tools"><button data-reply="1">پاسخ</button><button data-forward="1">فوروارد</button><button data-react="1">☺</button>${commentsBtn}${pinBtn}${ownTools}</div><div class="time">${time} ${edited} ${ticks}</div>`;
  if(!activeChat?.e2ee_enabled&&msg.body)loadLinkPreview(node,msg.body);
  node.querySelector("[data-reply]").onclick=()=>{replyTarget={id:msg.id,body:msg.body};$("replyBar").classList.remove("hidden");$("replyText").textContent=(msg.body||"📎 پیوست").slice(0,120);$("messageInput").focus()};
  node.querySelector("[data-forward]").onclick=()=>forwardMessage(msg);
  node.querySelector("[data-react]").onclick=()=>openReactionPicker(node,msg.id);
  node.querySelector("[data-comments]")?.addEventListener("click",async()=>{
    try{const source=activeChat;const thread=await api(`/api/messages/${msg.id}/discussion`,{method:"POST"});lastChannelChat=source;await selectChat(thread)}catch(e){toast(e.message)}
  });
  node.querySelectorAll("[data-rx]").forEach(b=>b.onclick=()=>toggleReaction(msg.id,b.dataset.rx));
  node.querySelectorAll("[data-kb-row]").forEach(b=>b.onclick=()=>pressButton(msg.id,b.dataset.kbRow));
  const ed=node.querySelector("[data-edit]");if(ed)ed.onclick=()=>editMessageModal(msg);
  const del=node.querySelector("[data-delete]");if(del)del.onclick=()=>deleteMessage(msg);
  const pin=node.querySelector("[data-pin]");if(pin)pin.onclick=()=>pinMessage(msg.id);
  return node;
}
const linkPreviewCache=new Map();
async function loadLinkPreview(node,body){
  const match=String(body||"").match(/https?:\/\/[^\s<>]+/i);if(!match)return;
  const url=match[0].replace(/[),.!?]+$/g,"");if(!url||url.length>2048)return;
  try{
    let info=linkPreviewCache.get(url);
    if(!info){info=await api(`/api/link-preview?url=${encodeURIComponent(url)}`);linkPreviewCache.set(url,info)}
    const slot=node.querySelector(".link-preview-slot");if(!slot||!node.isConnected)return;
    slot.innerHTML=`<a class="link-preview" href="${escapeHtml(info.url)}" target="_blank" rel="noopener noreferrer"><b>${escapeHtml(info.title)}</b><small>${escapeHtml(info.description||info.host)}</small><span>${escapeHtml(info.host)}</span></a>`;
  }catch(e){/* Preview is optional; the original link remains usable. */}
}
function openReactionPicker(node,mid){
  const old=node.querySelector(".rx-picker");if(old){old.remove();return}
  const p=document.createElement("div");p.className="rx-picker";
  p.innerHTML=REACTIONS.map(e=>`<button data-pick="${e}">${e}</button>`).join("");
  p.querySelectorAll("[data-pick]").forEach(b=>b.onclick=()=>{p.remove();toggleReaction(mid,b.dataset.pick)});
  node.querySelector(".rx-row").after(p);
}
async function toggleReaction(mid,emoji){
  try{await api(`/api/messages/${mid}/reactions`,{method:"POST",body:JSON.stringify({emoji})})}catch(e){toast(e.message)}
}
async function pressButton(mid,data){
  try{await api(`/api/messages/${mid}/callback`,{method:"POST",body:JSON.stringify({data})})}catch(e){toast(e.message)}
}
async function pinMessage(mid){
  try{await api(`/api/messages/${mid}/pin`,{method:"POST"});toast("پیام پین شد.")}catch(e){toast(e.message)}
}
async function addMessage(msg){
  if(activeChat?.e2ee_enabled)await decryptMessageBody(msg);
  if(msg.client_id&&outbox.has(msg.client_id)){
    outbox.delete(msg.client_id);
    document.querySelector(`.message.pending[data-cid="${msg.client_id}"]`)?.remove();
  }
  messageCache.set(msg.id,msg);latestMsgId=Math.max(latestMsgId,msg.id);
  const list=$("messageList");
  const nearBottom=list.scrollHeight-list.scrollTop-list.clientHeight<140;
  list.appendChild(buildMessage(msg));
  if(nearBottom||msg.sender?.id===me?.id)list.scrollTop=list.scrollHeight;
  markRead();
}
async function applyMessageUpdate(msg){
  if(activeChat?.e2ee_enabled)await decryptMessageBody(msg);
  messageCache.set(msg.id,msg);
  const old=selectedNodeFor(msg.id);
  if(old)old.replaceWith(buildMessage(msg));
}
function markSeenUpTo(lastId){
  document.querySelectorAll(".message.mine").forEach(node=>{
    if(Number(node.dataset.id)<=lastId){
      const t=node.querySelector(".ticks");
      if(t&&!t.classList.contains("seen")){t.classList.add("seen");t.textContent="✓✓";t.title="خوانده شد"}
    }
  });
}
function markRead(){
  if(!activeChat||!chatSocket||chatSocket.readyState!==WebSocket.OPEN||document.hidden)return;
  if(!latestMsgId||latestMsgId<=lastReadSent)return;
  lastReadSent=latestMsgId;
  chatSocket.send(JSON.stringify({type:"read",message_id:latestMsgId}));
}
async function sendChatText(body,replyId){
  const chat=activeChat;if(!chat)return;
  let wireBody=body;
  try{if(chat.e2ee_enabled)wireBody=await encryptBodyForChat(chat.id,body)}catch(e){toast(e.message);return}
  if(activeChat?.id!==chat.id)return;
  const cid=(crypto.randomUUID?crypto.randomUUID():`${Date.now()}-${Math.random().toString(16).slice(2)}`);
  outbox.set(cid,{client_id:cid,chat_id:chat.id,body,wire_body:wireBody,reply_to_id:replyId||null});
  const list=$("messageList");
  list.appendChild(buildMessage({pending:true,client_id:cid,body,sender:me}));
  list.scrollTop=list.scrollHeight;
  flushOutbox();
}
function flushOutbox(){
  if(!chatSocket||chatSocket.readyState!==WebSocket.OPEN)return;
  for(const item of outbox.values()){
    if(item.chat_id===activeChat?.id)chatSocket.send(JSON.stringify({body:item.wire_body||item.body,reply_to_id:item.reply_to_id,client_id:item.client_id}));
  }
}
async function uploadChatFile(chatId,file,caption=""){
  const fd=new FormData();fd.append("file",file);fd.append("caption",caption);
  toast("در حال ارسال فایل…");
  try{await api(`/api/chats/${chatId}/upload`,{method:"POST",body:fd})}catch(e){toast(e.message)}
}
function renderPinBar(){
  const bar=$("pinBar");if(!bar)return;
  const txt=activeChat?.pinned_text;
  bar.classList.toggle("hidden",!txt);
  $("pinText").textContent=txt?`📌 ${txt}`:"";
  $("pinClear").classList.toggle("hidden",!activeChat?.can_manage);
}
function showTyping(name){
  const el=$("typingLine");el.textContent=`${name} در حال نوشتن…`;el.classList.remove("hidden");
  clearTimeout(typingTimer);typingTimer=setTimeout(()=>el.classList.add("hidden"),4000);
}
function editMessageModal(msg){
  const current=messageCache.get(msg.id)||msg;
  openModal(`<h2>ویرایش پیام</h2><textarea id="editBody" maxlength="4000">${escapeHtml(current.body)}</textarea><button class="primary wide" id="saveEdit">ذخیره</button>`,()=>{
    $("saveEdit").onclick=async()=>{try{let body=$("editBody").value;if(activeChat?.e2ee_enabled)body=await encryptBodyForChat(activeChat.id,body);const updated=await api(`/api/messages/${msg.id}`,{method:"PATCH",body:JSON.stringify({body})});if(activeChat?.e2ee_enabled){updated.body=$("editBody").value;updated.encrypted=true}closeModal();applyMessageUpdate(updated)}catch(e){toast(e.message)}};
  });
}
async function deleteMessage(msg){
  if(!confirm("این پیام حذف شود؟"))return;
  try{const updated=await api(`/api/messages/${msg.id}`,{method:"DELETE"});applyMessageUpdate(updated)}catch(e){toast(e.message)}
}
async function jumpToMessage(id){
  if(!activeChat)return;
  let node=selectedNodeFor(id);
  if(!node){
    const chatId=activeChat.id;
    const [older,newer]=await Promise.all([
      api(`/api/chats/${chatId}/messages?before_id=${id+1}&limit=40`),
      api(`/api/chats/${chatId}/messages?after_id=${id}`)]);
    if(activeChat?.id!==chatId)return;
    const list=$("messageList");list.innerHTML="";
    for(const m of [...older,...newer]){if(activeChat?.e2ee_enabled)await decryptMessageBody(m);messageCache.set(m.id,m);list.appendChild(buildMessage(m))}
    oldestId=older[0]?.id||0;
    node=selectedNodeFor(id);
  }
  if(node){node.scrollIntoView({block:"center"});node.classList.add("flash");setTimeout(()=>node.classList.remove("flash"),1600)}
}

function setLiveBadge(on){const el=$("liveBadge");if(el)el.classList.toggle("hidden",!on)}
function connectChatSocket(id){
  clearTimeout(chatRetryTimer);
  if(chatSocket){chatSocket.onclose=null;chatSocket.close()}
  chatWantedId=id;
  const ws=new WebSocket(`${wsBase()}/ws/chat/${id}?token=${encodeURIComponent(token)}`);
  chatSocket=ws;
  ws.onopen=async()=>{
    if(chatSocket!==ws)return;
    const wasRetrying=chatRetry>0;
    chatRetry=0;setLiveBadge(false);
    clearInterval(chatPingTimer);
    chatPingTimer=setInterval(()=>{if(ws.readyState===WebSocket.OPEN)ws.send(JSON.stringify({type:"ping"}))},25000);
    if(wasRetrying)await catchUpMessages(id);
    flushOutbox();
    markRead();
  };
  ws.onmessage=e=>{
    const data=JSON.parse(e.data);
    if(data.type==="message"){
      addMessage(data.message);
      if(data.message.sender?.id!==me?.id)notifyUser("پیام جدید",`${data.message.sender?.display_name||"کاربر"}: ${(data.message.body||"").startsWith("E2EE1:")?"🔒 پیام رمزنگاری‌شده":(data.message.body||"📎 پیوست")}`);
    }
    else if(data.type==="message_edited"||data.type==="message_deleted")applyMessageUpdate(data.message);
    else if(data.type==="read_update"){if(data.user_id!==me?.id)markSeenUpTo(data.last_read_id)}
    else if(data.type==="typing"){if(data.user?.id!==me?.id)showTyping(data.user?.display_name||"کاربر")}
    else if(data.type==="reaction_update"){const m=messageCache.get(data.message_id);if(m){m.reactions=data.reactions;applyMessageUpdate(m)}}
    else if(data.type==="pin_update"){if(activeChat?.id===data.chat_id){activeChat.pinned_message_id=data.pinned_message_id;activeChat.pinned_text=data.pinned_text||"";renderPinBar()}}
    else if(data.type==="error"||data.type==="moderation")toast(data.message);
    else if(data.type==="court_verdict")toast("حکم دادگاه صادر شد: "+data.verdict);
  };
  ws.onerror=()=>{};
  ws.onclose=e=>{
    clearInterval(chatPingTimer);
    if(chatSocket!==ws||chatWantedId!==id)return;
    if(e.code===1008){setLiveBadge(false);toast("دسترسی به این گفت‌وگو قطع شده است.");return}
    scheduleChatReconnect(id);
  };
}
function scheduleChatReconnect(id){
  chatRetry++;
  setLiveBadge(true);
  if(chatRetry===4)toast("اتصال زنده قطع شد؛ در حال اتصال مجدد…");
  const delay=Math.min(15000,1000*2**Math.min(chatRetry,4));
  clearTimeout(chatRetryTimer);
  chatRetryTimer=setTimeout(()=>{if(chatWantedId===id&&activeChat?.id===id)connectChatSocket(id)},delay);
}
function ensureChatConnected(){
  if(!chatWantedId||!activeChat||activeChat.id!==chatWantedId)return;
  if(chatSocket?.readyState===WebSocket.OPEN||chatSocket?.readyState===WebSocket.CONNECTING)return;
  chatRetry=0;connectChatSocket(chatWantedId);
}
function stopChatSocket(){
  chatWantedId=null;clearTimeout(chatRetryTimer);clearInterval(chatPingTimer);chatRetry=0;setLiveBadge(false);
  if(chatSocket){chatSocket.onclose=null;chatSocket.close();chatSocket=null}
}
async function catchUpMessages(chatId){
  if(!latestMsgId)return;
  try{
    const missed=await api(`/api/chats/${chatId}/messages?after_id=${latestMsgId}`);
    if(activeChat?.id!==chatId)return;
    for(const m of missed){if(!messageCache.has(m.id)){if(activeChat?.e2ee_enabled)await decryptMessageBody(m);addMessage(m)}}
  }catch(e){/* the next reconnect tries again */}
}
async function openDm(username){
  try{const c=await api(`/api/dm/${encodeURIComponent(username)}`,{method:"POST"});await refreshData();await selectChat(c.id)}
  catch(e){toast(e.message)}
}
$("composer").addEventListener("submit",e=>{
  e.preventDefault();
  const body=$("messageInput").value.trim();if(!body||!activeChat)return;
  sendChatText(body,replyTarget?.id||null);
  $("messageInput").value="";replyTarget=null;$("replyBar").classList.add("hidden");
});
$("messageInput").addEventListener("input",()=>{
  const now=Date.now();
  if(chatSocket?.readyState===WebSocket.OPEN&&now-lastTypingSent>3000){lastTypingSent=now;chatSocket.send(JSON.stringify({type:"typing"}))}
});
$("loginTab").onclick=()=>switchAuth(false);$("registerTab").onclick=()=>switchAuth(true);
function switchAuth(register){
  $("loginTab").classList.toggle("active",!register);$("registerTab").classList.toggle("active",register);
  $("loginForm").classList.toggle("hidden",register);$("registerForm").classList.toggle("hidden",!register);
}
$("loginForm").onsubmit=async e=>{
  e.preventDefault();try{const data=await api("/api/auth/login",{method:"POST",body:JSON.stringify({username:$("loginUser").value,password:$("loginPass").value})});token=data.access_token;localStorage.setItem("wormakh_token",token);await startApp()}
  catch(err){toast(err.message)}
};
$("registerForm").onsubmit=async e=>{
  e.preventDefault();try{const data=await api("/api/auth/register",{method:"POST",body:JSON.stringify({username:$("regUser").value,display_name:$("regDisplay").value,password:$("regPass").value})});token=data.access_token;localStorage.setItem("wormakh_token",token);await startApp()}
  catch(err){toast(err.message)}
};
$("logoutBtn").onclick=()=>{localStorage.removeItem("wormakh_token");token="";if(chatSocket)chatSocket.close();if(voiceSocket)leaveVoice();location.reload()};
document.querySelectorAll("[data-view]").forEach(b=>b.addEventListener("click",()=>showView(b.dataset.view)));
$("openProfileBtn").onclick=()=>showView("profile");
$("chatInfoBtn").onclick=()=>openChatInfo();
$("privacyBtn").onclick=()=>showView("settings");
$("newDmBtn").onclick=()=>openModal(`<h2>گفت‌وگوی جدید</h2><label>نام کاربری</label><input id="dmName" placeholder="مثلاً Nima"><button class="primary wide" id="dmGo">شروع گفت‌وگو</button>`,()=>{$("dmGo").onclick=()=>{const v=$("dmName").value.trim();if(v){closeModal();openDm(v)}}});
let globalSearchTimer=null,globalSearchSeq=0;
$("searchBox").oninput=()=>{
  const q=$("searchBox").value.trim().toLowerCase();
  [...$("chatItems").children].forEach(el=>el.style.display=el.textContent.toLowerCase().includes(q)?"flex":"none");
  clearTimeout(globalSearchTimer);
  if(!q){renderUsers();return}
  const seq=++globalSearchSeq;
  globalSearchTimer=setTimeout(async()=>{
    try{
      const encoded=encodeURIComponent(q);
      const [found,bots]=await Promise.all([
        api(`/api/users/search?q=${encoded}`),
        api(`/api/bots/search?q=${encoded}`)
      ]);
      if(seq!==globalSearchSeq)return;
      // Bot directory results take priority; merge by the public bot/user ID.
      const merged=new Map();
      [...(bots||[]),...(found||[])].forEach(item=>{if(item?.id!=null&&!merged.has(item.id))merged.set(item.id,item)});
      renderUsers([...merged.values()]);
    }catch(e){console.warn("user/bot search",e);toast("جست‌وجو انجام نشد؛ اتصال سرور را بررسی کنید.")}
  },250);
};
$("emojiBtn").onclick=()=>showEmojiPicker();
$("attachBtn").onclick=()=>{if(!activeChat){toast("ابتدا یک گفت‌وگو را انتخاب کنید.");return}if(activeChat.e2ee_enabled){toast("ارسال فایل در چت رمزنگاری‌شده هنوز پشتیبانی نمی‌شود.");return}$("fileInput").click()};


function showEmojiPicker(){
  const emojis="😀 😃 😄 😁 😆 😅 😂 🙂 🙃 😉 😊 😍 🥰 😘 😎 🤩 🥳 😭 😢 😡 🤔 🤗 🤝 👍 👎 👏 🙌 🙏 💪 ❤️ 🧡 💛 💚 💙 💜 🖤 🤍 💔 💯 🔥 ✨ ⭐ 🌟 ⚡ ☀️ 🌙 ☁️ 🌈 🎉 🎊 🎈 🎁 🏆 ⚽ 🏀 🎮 🎧 🎵 🎤 📷 📱 💻 🚀 🚗 ✈️ 🏠 📌 📎 ✅ ❌ ⚠️ 🔒 🔓 💬 💭 📢 🔔 🕒 📅 🍎 🍕 🍔 🍟 🍫 ☕ 🥤 🌹 🌸 🌺 🌻 🌷 🐱 🐶 🦁 🐼 🦊 🐸 🐵 🐧 🦋";
  openModal(`<h2>انتخاب ایموجی</h2><div class="emoji-grid">${emojis.split(" ").map(e=>`<button class="emoji-choice">${e}</button>`).join("")}</div>`,()=>{
    document.querySelectorAll(".emoji-choice").forEach(b=>b.onclick=()=>{$("messageInput").value+=b.textContent;$("messageInput").focus();closeModal()});
  });
}
function forwardMessage(msg){
  const targets=chats.filter(c=>c.id!==activeChat?.id);
  openModal(`<h2>فوروارد پیام</h2><p>${escapeHtml(msg.body.slice(0,180))}</p><label>انتخاب گفت‌وگو</label><select id="forwardTarget">${targets.map(c=>`<option value="${c.id}">${escapeHtml(c.name)}</option>`).join("")}</select><button class="primary wide" id="doForward">ارسال فوروارد</button>`,()=>{
    $("doForward").onclick=async()=>{const dest=Number($("forwardTarget").value);const c=chats.find(x=>x.id===dest);if(!c)return;try{const wireBody=c.e2ee_enabled?await encryptBodyForChat(dest,msg.body):msg.body;const ws=new WebSocket(`${wsBase()}/ws/chat/${dest}?token=${encodeURIComponent(token)}`);ws.onopen=()=>{ws.send(JSON.stringify({body:wireBody,forwarded_from:activeChat?.name||"گفت‌وگو"}));ws.close();closeModal();toast("فوروارد شد.")};ws.onerror=()=>toast("فوروارد انجام نشد.")}catch(e){toast(e.message)}};
  });
}
async function loadCourtTools(chatId){
  try{
    courtData=await api(`/api/chats/${chatId}/court`);
    const status=$("courtStatus");
    if(status)status.textContent=courtData.state==="closed"?"پرونده مختومه است.":(courtData.current_speaker_id?`نوبت صحبت: شناسه ${courtData.current_speaker_id}`:"نوبت صحبت هنوز تعیین نشده است.");
    $("courtJudgeTools").classList.toggle("hidden",courtData.judge_id!==me.id);
  }catch(e){toast(e.message)}
}
async function courtAssignModal(){
  if(!activeChat)return;
  const options=users.map(u=>`<option value="${u.id}">${escapeHtml(u.display_name)} (@${escapeHtml(u.username)})</option>`).join("");
  openModal(`<h2>تعیین جایگاه‌های دادگاه</h2><label>هیئت منصفه (چند انتخاب با Ctrl)</label><select id="juryIds" multiple>${options}</select><label>دستیار قاضی</label><select id="assistantId"><option value="">بدون دستیار</option>${options}</select><label>وکیل‌ها</label><select id="lawyerIds" multiple>${options}</select><label>موکل‌ها</label><select id="clientIds" multiple>${options}</select><button class="primary wide" id="saveCourtRoles">ثبت جایگاه‌ها</button>`,()=>{
    const vals=id=>[...$(id).selectedOptions].map(o=>Number(o.value));
    $("saveCourtRoles").onclick=async()=>{try{await api(`/api/chats/${activeChat.id}/court/assign`,{method:"PATCH",body:JSON.stringify({jury_ids:vals("juryIds"),assistant_id:Number($("assistantId").value)||null,lawyer_ids:vals("lawyerIds"),client_ids:vals("clientIds")})});closeModal();toast("جایگاه‌ها تعیین شدند.")}catch(e){toast(e.message)}};
  });
}
async function courtTurnModal(){
  const options=users.map(u=>`<option value="${u.id}">${escapeHtml(u.display_name)}</option>`).join("");
  openModal(`<h2>تعیین نوبت صحبت</h2><label>شخص</label><select id="courtSpeaker"><option value="">پایان نوبت / سکوت</option>${options}</select><label>روش صحبت</label><select id="courtMode"><option value="text">تایپ</option><option value="voice">صدای زنده</option></select><button class="primary wide" id="setCourtTurn">اعمال نوبت</button>`,()=>{
    $("setCourtTurn").onclick=async()=>{try{await api(`/api/chats/${activeChat.id}/court/turn`,{method:"PATCH",body:JSON.stringify({speaker_id:Number($("courtSpeaker").value)||null,mode:$("courtMode").value})});closeModal();await loadCourtTools(activeChat.id);toast("نوبت صحبت به‌روزرسانی شد.")}catch(e){toast(e.message)}};
  });
}
async function courtVerdictModal(){
  openModal(`<h2>صدور حکم دادگاه</h2><label>متن حکم</label><textarea id="courtVerdictText" maxlength="2000" placeholder="متن حکم یا نتیجه پرونده..."></textarea><label>نوع حکم</label><select id="courtVerdictAction"><option value="close">مختومه</option><option value="mute">سکوت ۴۸ ساعته</option><option value="ban">محدودسازی ۴۸ ساعته</option></select><label>شناسه کاربر (برای سکوت/محدودسازی)</label><input id="courtTarget" type="number" placeholder="اختیاری"><button class="primary wide" id="issueCourtVerdict">صدور حکم</button><button class="call-muted wide" id="speakCourtVerdict">🔊 خواندن صوتی حکم</button>`,()=>{
    $("issueCourtVerdict").onclick=async()=>{try{const verdict=$("courtVerdictText").value.trim();await api(`/api/chats/${activeChat.id}/court/verdict`,{method:"POST",body:JSON.stringify({verdict,action:$("courtVerdictAction").value,target_user_id:Number($("courtTarget").value)||null})});closeModal();toast("حکم صادر شد و برای اعضا اعلام شد.")}catch(e){toast(e.message)}};
    $("speakCourtVerdict").onclick=()=>{const text=$("courtVerdictText").value.trim();if(!text){toast("ابتدا متن حکم را بنویسید.");return}if(!("speechSynthesis" in window)){toast("خواندن صوتی در این مرورگر پشتیبانی نمی‌شود.");return}const utterance=new SpeechSynthesisUtterance(text);utterance.lang="fa-IR";speechSynthesis.cancel();speechSynthesis.speak(utterance)};
  });
}

function showView(view){
  document.querySelectorAll(".nav-item").forEach(b=>b.classList.toggle("active",b.dataset.view===view));
  if(view==="chats"){if(activeChat)selectChat(activeChat.id);return}
  if(view==="groups"||view==="channels"){
    const kind=view==="groups"?"group":"channel";const subset=chats.filter(c=>c.kind===kind);
    openModal(`<h2>${view==="groups"?"گروه‌ها":"کانال‌ها"}</h2><div>${subset.map(c=>`<button class="chat-row" data-id="${c.id}">${escapeHtml(c.name)} · ${c.members} عضو</button>`).join("")||"موردی وجود ندارد."}</div>${isAdmin()?`<button class="primary wide" id="createRoom">＋ ساخت ${view==="groups"?"گروه":"کانال"}</button>`:""}`,()=>{
      document.querySelectorAll("[data-id]").forEach(b=>b.onclick=()=>{const id=Number(b.dataset.id);closeModal();selectChat(id)});
      if($("createRoom"))$("createRoom").onclick=()=>roomModal(kind);
    });return;
  }
  if(view==="profile"){profileModal();return}
  if(view==="ranks"){ranksModal();return}
  if(view==="settings"){settingsModal();return}
  if(view==="admin"){adminModal();return}
}
async function ranksModal(){
  try{
    const data=await api("/api/ranks");
    const rows=(data.ranks||[]).map((rank,index)=>`<div class="rank-row"><div class="rank-index">${index+1}</div><div class="rank-insignia">${escapeHtml(rank.insignia)}</div><div class="rank-copy"><b>${escapeHtml(rank.title)}</b><small>${rank.members?.length?`دارندگان: ${rank.members.map(escapeHtml).join("، ")}`:"هنوز دارنده‌ای برای این درجه معرفی نشده است."}</small></div></div>`).join("");
    const conditions=(data.conditions||[]).map(item=>`<li>${escapeHtml(item)}</li>`).join("");
    openModal(`<div class="ranks-heading"><span>🎖</span><div><h2>مقام‌ها و درجات</h2><p>فهرست کامل درجه‌ها و دارندگان اعلام‌شده</p></div></div><div class="rank-list">${rows}</div><section class="rank-conditions"><h3>🈷️ شرایط بالا رفتن درجه</h3><ol>${conditions}</ol></section>`,()=>{});
  }catch(e){toast(e.message)}
}
function openModal(html,ready){$("modalContent").innerHTML=html;$("modalBackdrop").classList.remove("hidden");if(ready)ready()}
function closeModal(){$("modalBackdrop").classList.add("hidden")}
$("closeModal").onclick=closeModal;$("modalBackdrop").onclick=e=>{if(e.target===$("modalBackdrop"))closeModal()};
$("cancelReply").onclick=()=>{replyTarget=null;$("replyBar").classList.add("hidden")};
$("courtAssignBtn").onclick=courtAssignModal;$("courtTurnBtn").onclick=courtTurnModal;$("courtVerdictBtn").onclick=courtVerdictModal;
function profileModal(){
  openModal(`<h2>ویرایش پروفایل</h2><label>نام نمایشی</label><input id="pName" maxlength="80" value="${escapeHtml(me.display_name)}"><label>بیوگرافی</label><textarea id="pBio" maxlength="500">${escapeHtml(me.bio||"")}</textarea><label>عکس پروفایل</label><input id="pAvatar" type="file" accept="image/png,image/jpeg,image/webp"><button class="primary wide" id="saveProfile">ذخیره تغییرات</button>`,()=>{
    $("saveProfile").onclick=async()=>{
      try{
        const file=$("pAvatar").files[0];
        if(file){const fd=new FormData();fd.append("file",file);me=await api("/api/profile/avatar",{method:"POST",body:fd})}
        me=await api("/api/profile",{method:"PATCH",body:JSON.stringify({display_name:$("pName").value,bio:$("pBio").value})});
        renderSelf();closeModal();toast("پروفایل ذخیره شد.");
      }catch(e){toast(e.message)}
    };
  });
}
function settingsModal(){
  const s=me.settings||{};
  openModal(`<h2>تنظیمات</h2><label>پوسته برنامه</label><select id="theme"><option value="dark">تاریک</option><option value="light">روشن (آزمایشی)</option></select><label>حریم خصوصی وضعیت آنلاین و آخرین بازدید</label><select id="privacy"><option value="everyone">همه کاربران</option><option value="contacts">فقط مخاطبان (گفت‌وگوی خصوصی مشترک)</option><option value="nobody">هیچ‌کس</option></select><label><input id="notify" type="checkbox" style="width:auto"> دریافت اعلان‌ها (با اعلان Push حتی وقتی برنامه بسته است)</label><button class="primary wide" id="saveSettings">ذخیره تنظیمات</button><hr style="border-color:#173653;margin:20px 0"><h2>تغییر رمز عبور</h2><label>رمز فعلی</label><input type="password" id="oldPass"><label>رمز جدید (حداقل ۸ کاراکتر)</label><input type="password" id="newPass"><button class="primary wide" id="changePass">تغییر رمز</button><hr style="border-color:#173653;margin:20px 0"><h2>نشست‌های فعال</h2><div id="sessionsList">در حال بارگذاری…</div><button class="danger wide" id="revokeOthers">خروج از همه نشست‌های دیگر</button>`,()=>{
    $("theme").value=s.theme||"dark";$("privacy").value=s.privacy||"everyone";$("notify").checked=s.notifications!==false;
    $("saveSettings").onclick=async()=>{try{if($("notify").checked&&"Notification" in window&&Notification.permission==="default")await Notification.requestPermission();me=await api("/api/profile",{method:"PATCH",body:JSON.stringify({settings:{theme:$("theme").value,privacy:$("privacy").value,online_privacy:$("privacy").value,notifications:$("notify").checked}})});if($("notify").checked)enablePush().catch(()=>{});closeModal();toast("تنظیمات ذخیره شد.")}catch(e){toast(e.message)}};
    $("changePass").onclick=async()=>{try{await api("/api/auth/change-password",{method:"POST",body:JSON.stringify({old_password:$("oldPass").value,new_password:$("newPass").value})});toast("رمز عبور تغییر کرد؛ نشست‌های دیگر بسته شدند.")}catch(e){toast(e.message)}};
    $("revokeOthers").onclick=async()=>{try{await api("/api/sessions/revoke-others",{method:"POST"});toast("نشست‌های دیگر بسته شدند.");loadSessions()}catch(e){toast(e.message)}};
    loadSessions();
  });
}
async function loadSessions(){
  const box=$("sessionsList");if(!box)return;
  try{
    const list=await api("/api/sessions");
    box.innerHTML=list.map(x=>`<div class="admin-user"><span><b>${x.current?"این دستگاه":"نشست دیگر"}</b><br><small>${escapeHtml((x.user_agent||"نامشخص").slice(0,70))}</small><br><small>${x.ip?escapeHtml(x.ip)+" · ":""}${x.last_seen?formatSeen(x.last_seen):""}</small></span>${x.current?"":`<button data-sess="${x.id}">خروج</button>`}</div>`).join("");
    box.querySelectorAll("[data-sess]").forEach(b=>b.onclick=async()=>{try{await api(`/api/sessions/${b.dataset.sess}`,{method:"DELETE"});loadSessions()}catch(e){toast(e.message)}});
  }catch(e){box.textContent=e.message}
}
function roomModal(kind){
  openModal(`<h2>ساخت ${kind==="group"?"گروه جدید":kind==="court"?"اتاق دادگاه":"کانال جدید"}</h2><label>نام</label><input id="roomName" maxlength="100"><label>توضیحات</label><textarea id="roomDesc" maxlength="500"></textarea><button class="primary wide" id="roomCreate">ساخت</button>`,()=>{
    $("roomCreate").onclick=async()=>{try{const c=await api("/api/chats",{method:"POST",body:JSON.stringify({name:$("roomName").value,description:$("roomDesc").value,kind})});closeModal();await refreshData();await selectChat(c.id);toast("ساخته شد.")}catch(e){toast(e.message)}};
  });
}
async function adminModal(){
  try{
    const list=await api("/api/admin/users");
    openModal(`<h2>پنل مدیریت ورماخ‌رسان</h2><p class="tagline">مدیریت تیک آبی و تگ کاربران · فقط Radvin و sam</p><div id="adminList">${list.map(u=>`<div class="admin-user"><span><b>${escapeHtml(u.username)} ${verified(u)}</b><br>${escapeHtml(u.tag||"بدون تگ")}</span><button data-verify="${u.id}" data-state="${u.verified}">${u.verified?"لغو تیک":"تیک آبی"}</button><button data-tag="${u.id}">تغییر تگ</button><button data-warn="${u.id}">اخطار</button>${u.banned?`<button data-unban="${u.id}">رفع مسدودی</button>`:""}</div>`).join("")}</div><button class="primary wide" id="adminCreateGroup">＋ ساخت گروه</button><button class="primary wide" id="adminCreateChannel" style="margin-top:8px">＋ ساخت کانال</button><button class="primary wide" id="adminCreateCourt" style="margin-top:8px">⚖ ساخت اتاق دادگاه</button>`,()=>{
      document.querySelectorAll("[data-verify]").forEach(b=>b.onclick=async()=>{try{await api(`/api/admin/users/${b.dataset.verify}/verify`,{method:"PATCH",body:JSON.stringify({verified:b.dataset.state!=="true"})});await refreshData();toast("وضعیت تیک تغییر کرد.");adminModal()}catch(e){toast(e.message)}});
      document.querySelectorAll("[data-tag]").forEach(b=>b.onclick=()=>{const id=b.dataset.tag;openModal(`<h2>تغییر تگ کاربر</h2><label>تگ جدید</label><input id="newTag" maxlength="100"><button class="primary wide" id="saveTag">ذخیره</button>`,()=>{$("saveTag").onclick=async()=>{try{await api(`/api/admin/users/${id}/tag`,{method:"PATCH",body:JSON.stringify({tag:$("newTag").value})});await refreshData();toast("تگ ذخیره شد.");adminModal()}catch(e){toast(e.message)}}})});
      document.querySelectorAll("[data-warn]").forEach(b=>b.onclick=async()=>{const reason=prompt("دلیل اخطار:","ارسال اسپم یا نقض قوانین");if(reason===null)return;try{const r=await api(`/api/admin/users/${b.dataset.warn}/warning`,{method:"POST",body:JSON.stringify({reason})});toast(r.muted_until?"دو اخطار ثبت شد؛ سکوت ۴۸ ساعته اعمال شد.":"اخطار ثبت شد.");adminModal()}catch(e){toast(e.message)}});
      document.querySelectorAll("[data-unban]").forEach(b=>b.onclick=async()=>{try{await api(`/api/admin/users/${b.dataset.unban}/unban`,{method:"PATCH"});toast("مسدودی برداشته شد.");adminModal()}catch(e){toast(e.message)}});
      $("adminCreateGroup").onclick=()=>roomModal("group");$("adminCreateChannel").onclick=()=>roomModal("channel");$("adminCreateCourt").onclick=()=>roomModal("court");
    });
  }catch(e){toast(e.message)}
}

async function joinVoice(roomId){
  if(voiceSocket){toast("از تماس فعلی خارج شوید.");return}
  try{
    localStream=await navigator.mediaDevices.getUserMedia({audio:true,video:false});
    voiceRoomId=roomId;
    voiceSocket=new WebSocket(`${wsBase()}/ws/voice/${roomId}?token=${encodeURIComponent(token)}`);
    $("voiceDock").classList.remove("hidden");$("voiceStatus").textContent="در حال اتصال به اتاق...";
    voiceSocket.onopen=()=>$("voiceStatus").textContent="متصل؛ میکروفون فعال";
    voiceSocket.onmessage=async e=>{
      const data=JSON.parse(e.data);
      if(data.type==="peers"){for(const p of data.peers){const pc=makePeer(p.id);const offer=await pc.createOffer();await pc.setLocalDescription(offer);sendSignal(p.id,{description:pc.localDescription})}}
      if(data.type==="signal"){
        const from=data.from, sig=data.signal;let pc=peers.get(from)||makePeer(from);
        if(sig.description){
          await pc.setRemoteDescription(new RTCSessionDescription(sig.description));
          if(sig.description.type==="offer"){const answer=await pc.createAnswer();await pc.setLocalDescription(answer);sendSignal(from,{description:pc.localDescription})}
        }else if(sig.candidate){try{await pc.addIceCandidate(new RTCIceCandidate(sig.candidate))}catch(err){console.warn(err)}}
      }
      if(data.type==="peer_left"){closePeer(data.peer_id)}
      if(data.type==="peer_joined")toast(`${data.peer.username} وارد اتاق ویس‌کال شد.`);
      if(data.type==="court_turn_changed"&&(data.mode!=="voice"||(data.speaker_id!==me.id&&courtData?.judge_id!==me.id))){toast("نوبت صحبت صوتی شما پایان یافت.");leaveVoice()}
      if(data.type==="court_closed"){toast("پرونده دادگاه مختومه شد.");leaveVoice()}
    };
    voiceSocket.onclose=()=>{if(voiceSocket){voiceSocket=null} $("voiceStatus").textContent="اتصال بسته شد";};
    voiceSocket.onerror=()=>toast("خطا در اتصال ویس‌کال.");
    $("voiceCallBtn").classList.add("active");
    $("voiceNav").classList.add("in-call");
    $("voiceNav").querySelector("span").textContent="خروج از اتاق ویس‌کال";
  }catch(e){toast("برای ویس‌کال باید اجازه میکروفون بدهید: "+e.message);leaveVoice()}
}
function makePeer(id){
  if(peers.has(id))return peers.get(id);
  const pc=new RTCPeerConnection({iceServers:[{urls:"stun:stun.l.google.com:19302"}]});
  localStream?.getTracks().forEach(t=>pc.addTrack(t,localStream));
  pc.onicecandidate=e=>{if(e.candidate)sendSignal(id,{candidate:e.candidate})};
  pc.ontrack=e=>{let audio=document.getElementById("audio-"+id);if(!audio){audio=document.createElement("audio");audio.id="audio-"+id;audio.autoplay=true;document.body.appendChild(audio)}audio.srcObject=e.streams[0]};
  peers.set(id,pc);return pc;
}
function sendSignal(target,signal){if(voiceSocket?.readyState===WebSocket.OPEN)voiceSocket.send(JSON.stringify({type:"signal",target,signal}))}
function closePeer(id){const pc=peers.get(id);if(pc)pc.close();peers.delete(id);document.getElementById("audio-"+id)?.remove()}
function leaveVoice(){
  if(voiceSocket){voiceSocket.close();voiceSocket=null}
  peers.forEach((pc,id)=>closePeer(id));localStream?.getTracks().forEach(t=>t.stop());localStream=null;voiceRoomId=null;
  $("voiceDock").classList.add("hidden");$("voiceCallBtn").classList.remove("active");
  $("voiceNav").classList.remove("in-call");
  if($("voiceNav").querySelector("span"))$("voiceNav").querySelector("span").textContent="اتاق ویس‌کال عمومی";
}
$("voiceCallBtn").onclick=()=>{
  if(!activeChat){toast("ابتدا یک گفت‌وگو را انتخاب کنید.");return}
  if(activeChat.kind==="direct"){
    const target=users.find(u=>u.display_name===activeChat.name||u.username===activeChat.name);
    if(target)chooseCallMode(target);else toast("کاربر این گفت‌وگو پیدا نشد.");
  }else if(activeChat.original_name==="اتاق چت عمومی"||activeChat.kind==="court")joinVoice(activeChat.id);
  else toast("برای تماس خصوصی، از آیکون تلفن کنار نام مخاطب استفاده کنید. اتاق عمومی ویس همیشه در دسترس است.");
};
$("voiceNav").onclick=()=>{
  const general=chats.find(c=>c.original_name==="اتاق چت عمومی");
  if(!general){toast("اتاق عمومی پیدا نشد.");return}
  selectChat(general.id).then(()=>joinVoice(general.id));
};
$("leaveVoiceBtn").onclick=leaveVoice;
$("mobileBack").onclick=()=>{document.querySelector(".app").classList.remove("chat-open");stopChatSocket()};


// Always-on presence connection carries incoming call invitations. The microphone is
// requested only after the user explicitly accepts/starts a call.
function connectPresence(){
  if(presenceSocket?.readyState===WebSocket.OPEN)return Promise.resolve();
  if(presenceSocket?.readyState===WebSocket.CONNECTING&&presenceReadyPromise)return presenceReadyPromise;
  presenceReadyPromise=new Promise((resolve,reject)=>{
    const ws=new WebSocket(`${wsBase()}/ws/presence?token=${encodeURIComponent(token)}`);
    presenceSocket=ws;
    const failTimer=setTimeout(()=>reject(new Error("مهلت اتصال تماس تمام شد.")),8000);
    ws.onopen=()=>{clearTimeout(failTimer);resolve()};
    ws.onerror=()=>{clearTimeout(failTimer);reject(new Error("اتصال تماس برقرار نشد."))};
    ws.onclose=()=>{
      if(presenceSocket===ws)presenceSocket=null;
      if(currentCall)finishDirectCall(false,"اتصال تماس قطع شد.");
      if(token)setTimeout(()=>connectPresence().catch(()=>{}),5000);
    };
    ws.onmessage=e=>handlePresenceEvent(JSON.parse(e.data));
  });
  return presenceReadyPromise;
}
function sendPresence(payload){
  if(presenceSocket?.readyState===WebSocket.OPEN)presenceSocket.send(JSON.stringify(payload));
  else toast("اتصال اعلان‌ها برقرار نیست؛ دوباره تلاش کنید.");
}
function handlePresenceEvent(data){
  if(data.type==="new_message_notification"){
    const c=chats.find(x=>x.id===data.chat_id);
    if(c&&activeChat?.id!==data.chat_id){c.unread=(c.unread||0)+1;c.last_message=data.body;renderChats()}
  }
  if(data.type==="mention"){toast(`${data.sender} شما را در «${data.chat_name}» منشن کرد.`);notifyUser(`منشن در ${data.chat_name}`,`${data.sender}: ${data.body}`);return}
  if(data.type==="callback_answer"){toast(data.text||"انجام شد.");return}
  if(data.type==="presence_snapshot"){onlineIds=new Set(data.online||[]);renderUsers();renderSubtitle();return}
  if(data.type==="presence"){
    if(data.online)onlineIds.add(data.user_id);else onlineIds.delete(data.user_id);
    const u=users.find(x=>x.id===data.user_id);if(u&&data.last_seen)u.last_seen=data.last_seen;
    renderUsers();renderSubtitle();return;
  }
  if(data.type==="group_call_invite"){showGroupInvite(data);return}
  if(data.type==="new_message_notification"){
    if(activeChat?.id!==data.chat_id)notifyUser(data.chat_name||"پیام جدید",`${data.sender}: ${data.body}`);
    return;
  }
  if(data.type==="moderation"){toast(data.message||"محدودیت حساب به‌روزرسانی شد.");notifyUser("اخطار حساب",data.message||"وضعیت اخطار شما تغییر کرد.");return}
  if(data.type==="incoming_call"){
    if(currentCall){sendPresence({type:"call_response",call_id:data.call_id,accepted:false});return}
    currentCall={id:data.call_id,peer:data.caller,role:"callee",status:"incoming",video:!!data.video};
    notifyUser("تماس ورودی",`${data.caller.display_name||data.caller.username} با شما تماس می‌گیرد.`);
    showIncomingCall(data.caller);
  }
  if(data.type==="call_ringing"){
    if(!currentCall){sendPresence({type:"call_cancel",call_id:data.call_id});return}
    currentCall.id=data.call_id;
    currentCall.peer=data.callee;currentCall.status="ringing";showOutgoingCall(data.callee);
    callTimeout=setTimeout(()=>{if(currentCall?.id===data.call_id){sendPresence({type:"call_cancel",call_id:data.call_id});finishDirectCall(false,"پاسخی دریافت نشد.")}},40000);
  }
  if(data.type==="call_accepted"){
    if(!currentCall||currentCall.id!==data.call_id)return;
    clearTimeout(callTimeout);currentCall.status="connecting";showActiveCall(currentCall.video?"در حال اتصال تصویری...":"در حال اتصال صوتی...");beginDirectCallMedia().catch(err=>{toast("اتصال صوتی ناموفق بود: "+err.message);finishDirectCall(true)});
  }
  if(data.type==="call_declined")finishDirectCall(false,"تماس توسط کاربر رد شد.");
  if(data.type==="call_cancelled")finishDirectCall(false,"تماس لغو شد.");
  if(data.type==="call_ended")finishDirectCall(false,data.reason||"تماس پایان یافت.");
  if(data.type==="call_error"){
    toast(data.message||"خطای تماس.");
    if(currentCall?.role==="caller")finishDirectCall(false);
  }
}
function chooseCallMode(user){
  openModal(`<h2>نوع تماس</h2><p>روش تماس با ${escapeHtml(user.display_name||user.username)} را انتخاب کنید.</p><div class="call-actions"><button class="primary" id="audioCallChoice">☎ صوتی</button><button class="primary" id="videoCallChoice">▣ تصویری</button></div>`,()=>{
    $("audioCallChoice").onclick=()=>{closeModal();startDirectCall(user,false)};
    $("videoCallChoice").onclick=()=>{closeModal();startDirectCall(user,true)};
  });
}
async function startDirectCall(user, video=false){
  if(!user||!user.id)return;
  if(currentCall){toast("ابتدا تماس فعلی را پایان دهید.");return}
  try{
    await connectPresence();
    currentCall={peer:user,role:"caller",status:"requesting",video:!!video};
    showOutgoingCall(user,"در حال ارسال درخواست تماس...");
    sendPresence({type:"call_request",target_user_id:user.id,video:!!video});
  }catch(e){currentCall=null;toast(e.message)}
}
function showIncomingCall(caller){
  openModal(`<div class="call-modal"><div class="call-ringing-icon">☎</div><h2>تماس ورودی</h2><div class="call-peer-name">${escapeHtml(caller.display_name||caller.username)} ${verified(caller)}</div><p>در حال تماس ${currentCall?.video?"تصویری":"صوتی"} با شماست.</p><div class="call-actions"><button class="danger" id="declineCall">رد تماس</button><button class="primary" id="acceptCall">پذیرفتن تماس</button></div></div>`,()=>{
    $("declineCall").onclick=()=>{sendPresence({type:"call_response",call_id:currentCall.id,accepted:false});finishDirectCall(false,"تماس رد شد.")};
    $("acceptCall").onclick=()=>{currentCall.status="accepted";sendPresence({type:"call_response",call_id:currentCall.id,accepted:true});showActiveCall("در حال برقراری تماس...")};
  });
}
function showOutgoingCall(user,message="در حال زنگ خوردن..."){
  openModal(`<div class="call-modal"><div class="call-ringing-icon">☎</div><h2>تماس خروجی</h2><div class="call-peer-name">${escapeHtml(user.display_name||user.username)} ${verified(user)}</div><p id="callStateText">${escapeHtml(message)}</p><button class="danger wide" id="cancelCall">لغو تماس</button></div>`,()=>{
    $("cancelCall").onclick=()=>{if(currentCall?.id)sendPresence({type:"call_cancel",call_id:currentCall.id});finishDirectCall(false,"تماس لغو شد.")};
  });
}
function showActiveCall(message){
  const peer=currentCall?.peer||{};
  openModal(`<div class="call-modal"><div class="call-ringing-icon active-call-icon">☎</div><h2>${currentCall?.video?"تماس تصویری":"تماس صوتی"}</h2><div class="call-peer-name">${escapeHtml(peer.display_name||peer.username||"کاربر") } ${verified(peer)}</div><p id="callStateText">${escapeHtml(message)}</p><div class="call-actions"><button class="danger" id="hangupCall">پایان تماس</button><button class="call-muted" id="muteCall">بی‌صدا کردن میکروفون</button></div></div>`,()=>{
    $("hangupCall").onclick=()=>finishDirectCall(true,"تماس پایان یافت.");
    $("muteCall").onclick=()=>{
      const track=callLocalStream?.getAudioTracks()[0];if(!track)return;
      track.enabled=!track.enabled;$("muteCall").textContent=track.enabled?"بی‌صدا کردن میکروفون":"فعال کردن میکروفون";
    };
  });
}
async function beginDirectCallMedia(){
  callLocalStream=await navigator.mediaDevices.getUserMedia({audio:true,video:!!currentCall?.video});
  if(!currentCall)return;
  if(currentCall.video){
    let localVideo=document.getElementById("direct-call-local-video");
    if(!localVideo){localVideo=document.createElement("video");localVideo.id="direct-call-local-video";localVideo.autoplay=true;localVideo.muted=true;localVideo.playsInline=true;localVideo.className="call-video";const modal=document.querySelector(".modal");if(modal)modal.appendChild(localVideo)}
    localVideo.srcObject=callLocalStream;
  }
  const ws=new WebSocket(`${wsBase()}/ws/call-media/${currentCall.id}?token=${encodeURIComponent(token)}`);
  callMediaSocket=ws;
  ws.onmessage=async e=>{
    const data=JSON.parse(e.data);
    if(data.type==="peer_ready"&&currentCall?.role==="caller"){
      if(!callPeerConnection)createCallPeerConnection();
      const offer=await callPeerConnection.createOffer();
      await callPeerConnection.setLocalDescription(offer);
      sendCallSignal({description:callPeerConnection.localDescription});
    }
    if(data.type==="signal")await handleCallSignal(data.signal);
    if(data.type==="peer_left")finishDirectCall(true,"طرف مقابل از تماس خارج شد.");
  };
  ws.onopen=()=>{};
  ws.onerror=()=>toast("خطا در کانال صوتی تماس.");
  ws.onclose=()=>{if(currentCall&&currentCall.status==="connecting")finishDirectCall(false,"ارتباط صوتی قطع شد.")};
}
function createCallPeerConnection(){
  callPeerConnection=new RTCPeerConnection({iceServers:[{urls:"stun:stun.l.google.com:19302"}]});
  callLocalStream?.getTracks().forEach(track=>callPeerConnection.addTrack(track,callLocalStream));
  callPeerConnection.onicecandidate=e=>{if(e.candidate)sendCallSignal({candidate:e.candidate})};
  callPeerConnection.ontrack=e=>{
    if(currentCall?.video){
      let video=document.getElementById("direct-call-video");
      if(!video){video=document.createElement("video");video.id="direct-call-video";video.autoplay=true;video.playsInline=true;video.className="call-video";document.querySelector(".modal")?.appendChild(video)}
      video.srcObject=e.streams[0];
    }else{
      let audio=document.getElementById("direct-call-audio");
      if(!audio){audio=document.createElement("audio");audio.id="direct-call-audio";audio.autoplay=true;document.body.appendChild(audio)}
      audio.srcObject=e.streams[0];
    }
  };
  callPeerConnection.onconnectionstatechange=()=>{
    if(callPeerConnection?.connectionState==="connected"){
      currentCall.status="active";const state=$("callStateText");if(state)state.textContent="تماس برقرار است.";
    }
    if(["failed","disconnected"].includes(callPeerConnection?.connectionState)){
      const state=$("callStateText");if(state)state.textContent="ارتباط ناپایدار است؛ شبکه را بررسی کنید.";
    }
  };
}
function sendCallSignal(signal){if(callMediaSocket?.readyState===WebSocket.OPEN)callMediaSocket.send(JSON.stringify({type:"signal",signal}))}
async function handleCallSignal(signal){
  if(!callPeerConnection)createCallPeerConnection();
  if(signal?.description){
    await callPeerConnection.setRemoteDescription(new RTCSessionDescription(signal.description));
    for(const candidate of pendingIceCandidates.splice(0)){
      try{await callPeerConnection.addIceCandidate(new RTCIceCandidate(candidate))}catch(e){console.warn(e)}
    }
    if(signal.description.type==="offer"){
      const answer=await callPeerConnection.createAnswer();await callPeerConnection.setLocalDescription(answer);
      sendCallSignal({description:callPeerConnection.localDescription});
    }
  }else if(signal?.candidate){
    if(callPeerConnection.remoteDescription)await callPeerConnection.addIceCandidate(new RTCIceCandidate(signal.candidate));
    else pendingIceCandidates.push(signal.candidate);
  }
}
function finishDirectCall(notify=false,message=""){
  if(notify&&currentCall?.id)sendPresence({type:"call_end",call_id:currentCall.id});
  clearTimeout(callTimeout);callTimeout=null;
  if(callMediaSocket){callMediaSocket.onclose=null;callMediaSocket.close();callMediaSocket=null}
  if(callPeerConnection){callPeerConnection.close();callPeerConnection=null}
  callLocalStream?.getTracks().forEach(track=>track.stop());callLocalStream=null;
  document.getElementById("direct-call-audio")?.remove();document.getElementById("direct-call-video")?.remove();document.getElementById("direct-call-local-video")?.remove();pendingIceCandidates=[];currentCall=null;
  closeModal();if(message)toast(message);
}

if("serviceWorker" in navigator && location.protocol.startsWith("http")){navigator.serviceWorker.register("/sw.js").catch(()=>{});}
startApp();
// ---- Group video call: full mesh WebRTC, signalled through /ws/group-call/{chat_id} ----
function gcTile(id,name,stream,mine){
  let el=document.getElementById("gc-"+id);
  if(!el){
    el=document.createElement("div");el.id="gc-"+id;el.className="gc-tile";
    el.innerHTML=`<video autoplay playsinline${mine?" muted":""}></video><span class="gc-name"></span>`;
    $("gcGrid").appendChild(el);
  }
  el.querySelector(".gc-name").textContent=name;
  const v=el.querySelector("video");
  if(stream&&v.srcObject!==stream)v.srcObject=stream;
  $("gcCount").textContent=`${$("gcGrid").children.length} نفر`;
}
function gcRemoveTile(id){document.getElementById("gc-"+id)?.remove();$("gcCount").textContent=`${$("gcGrid").children.length} نفر`}
async function joinGroupCall(chatId){
  if(gcSocket){toast("شما هم‌اکنون در تماس تصویری گروهی هستید.");return}
  if(currentCall||voiceSocket){toast("ابتدا تماس فعلی را پایان دهید.");return}
  try{gcStream=await navigator.mediaDevices.getUserMedia({audio:true,video:true})}
  catch(e){toast("برای تماس تصویری باید اجازه میکروفون و دوربین بدهید.");return}
  gcChatId=chatId;
  const chat=chats.find(c=>c.id===chatId);
  $("gcTitle").textContent=`تماس تصویری گروهی · ${chat?.name||""}`;
  $("gcGrid").innerHTML="";
  $("groupCall").classList.remove("hidden");
  $("gcMic").textContent="میکروفون: روشن";$("gcCam").textContent="دوربین: روشن";
  gcTile(me.id,me.display_name||me.username,gcStream,true);
  const ws=new WebSocket(`${wsBase()}/ws/group-call/${chatId}?token=${encodeURIComponent(token)}`);
  gcSocket=ws;
  ws.onmessage=async e=>{
    const d=JSON.parse(e.data);
    if(d.type==="room"){for(const p of d.peers){gcInfo.set(p.id,p);await gcOffer(p.id)}}
    else if(d.type==="peer_joined"){gcInfo.set(d.peer.id,d.peer);toast(`${d.peer.display_name||d.peer.username} وارد تماس شد.`)}
    else if(d.type==="signal")await gcHandleSignal(d.from,d.signal);
    else if(d.type==="peer_left")gcClosePeer(d.peer_id);
    else if(d.type==="error"){toast(d.message);leaveGroupCall()}
  };
  ws.onclose=()=>{if(gcSocket===ws)leaveGroupCall()};
  ws.onerror=()=>toast("اتصال تماس گروهی برقرار نشد.");
}
function gcSend(target,signal){if(gcSocket?.readyState===WebSocket.OPEN)gcSocket.send(JSON.stringify({type:"signal",target,signal}))}
function gcMakePeer(id){
  if(gcPeers.has(id))return gcPeers.get(id);
  const pc=new RTCPeerConnection({iceServers:[{urls:"stun:stun.l.google.com:19302"}]});
  gcStream?.getTracks().forEach(t=>pc.addTrack(t,gcStream));
  pc.onicecandidate=e=>{if(e.candidate)gcSend(id,{candidate:e.candidate})};
  pc.ontrack=e=>{const info=gcInfo.get(id)||{};gcTile(id,info.display_name||info.username||"کاربر",e.streams[0],false)};
  pc.onconnectionstatechange=()=>{if(["failed","closed"].includes(pc.connectionState))gcClosePeer(id)};
  gcPeers.set(id,pc);return pc;
}
async function gcOffer(id){const pc=gcMakePeer(id);const offer=await pc.createOffer();await pc.setLocalDescription(offer);gcSend(id,{description:pc.localDescription})}
async function gcHandleSignal(from,sig){
  const pc=gcMakePeer(from);
  if(sig.description){
    await pc.setRemoteDescription(new RTCSessionDescription(sig.description));
    if(sig.description.type==="offer"){const answer=await pc.createAnswer();await pc.setLocalDescription(answer);gcSend(from,{description:pc.localDescription})}
  }else if(sig.candidate){try{await pc.addIceCandidate(new RTCIceCandidate(sig.candidate))}catch(err){console.warn(err)}}
}
function gcClosePeer(id){const pc=gcPeers.get(id);if(pc)pc.close();gcPeers.delete(id);gcInfo.delete(id);gcRemoveTile(id)}
function leaveGroupCall(){
  const ws=gcSocket;gcSocket=null;
  if(ws){if(ws.readyState===WebSocket.OPEN)ws.send(JSON.stringify({type:"leave"}));ws.close()}
  [...gcPeers.keys()].forEach(gcClosePeer);
  gcStream?.getTracks().forEach(t=>t.stop());gcStream=null;gcChatId=null;
  $("gcGrid").innerHTML="";$("groupCall").classList.add("hidden");
}
$("gcMic").onclick=()=>{const t=gcStream?.getAudioTracks()[0];if(!t)return;t.enabled=!t.enabled;$("gcMic").textContent=t.enabled?"میکروفون: روشن":"میکروفون: خاموش"};
$("gcCam").onclick=()=>{const t=gcStream?.getVideoTracks()[0];if(!t)return;t.enabled=!t.enabled;$("gcCam").textContent=t.enabled?"دوربین: روشن":"دوربین: خاموش"};
$("gcLeave").onclick=leaveGroupCall;
$("groupCallBtn").onclick=()=>{
  if(!activeChat){toast("ابتدا یک گفت‌وگو را انتخاب کنید.");return}
  if(activeChat.kind==="channel"){toast("تماس گروهی در کانال‌ها فعال نیست.");return}
  joinGroupCall(activeChat.id);
};
function showGroupInvite(d){
  if(gcSocket)return;
  const bar=$("gcInvite");
  bar.innerHTML=`<span>${escapeHtml(d.by)} تماس تصویری گروهی را در «${escapeHtml(d.chat_name)}» شروع کرده است.</span><button class="primary" id="gcJoinInvite">پیوستن</button><button id="gcDismissInvite">بستن</button>`;
  bar.classList.remove("hidden");
  $("gcJoinInvite").onclick=()=>{bar.classList.add("hidden");joinGroupCall(d.chat_id)};
  $("gcDismissInvite").onclick=()=>bar.classList.add("hidden");
  clearTimeout(showGroupInvite.timer);
  showGroupInvite.timer=setTimeout(()=>bar.classList.add("hidden"),30000);
}

// ---- Background push (works when the app/browser is closed, on HTTPS) ----
function urlB64ToUint8Array(b64){
  const pad="=".repeat((4-b64.length%4)%4);
  const raw=atob((b64+pad).replace(/-/g,"+").replace(/_/g,"/"));
  return Uint8Array.from(raw,c=>c.charCodeAt(0));
}
async function enablePush(){
  if(!("serviceWorker" in navigator)||!("PushManager" in window)||!("Notification" in window)){toast("این مرورگر اعلان پس‌زمینه را پشتیبانی نمی‌کند.");return false}
  if(Notification.permission!=="granted"){
    const p=await Notification.requestPermission();
    if(p!=="granted"){toast("اجازه نمایش اعلان داده نشد.");return false}
  }
  const reg=await navigator.serviceWorker.ready;
  let sub=await reg.pushManager.getSubscription();
  if(!sub){
    const {key}=await api("/api/push/public-key");
    sub=await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:urlB64ToUint8Array(key)});
  }
  await api("/api/push/subscribe",{method:"POST",body:JSON.stringify(sub.toJSON())});
  return true;
}

document.addEventListener("visibilitychange",()=>{if(!document.hidden){ensureChatConnected();markRead()}});
window.addEventListener("online",ensureChatConnected);

// ---------------- new in 2.5: attachments, voice notes, search, chat info, join links ----------------
$("fileInput").onchange=()=>{
  const f=$("fileInput").files[0];
  if(f&&activeChat&&!activeChat.e2ee_enabled)uploadChatFile(activeChat.id,f,$("messageInput").value.trim());
  else if(f&&activeChat?.e2ee_enabled)toast("ارسال فایل در چت رمزنگاری‌شده هنوز پشتیبانی نمی‌شود.");
  if(f)$("messageInput").value="";
  $("fileInput").value="";
};
$("recordBtn").onclick=async()=>{
  if(recorder){recorder.stop();return}
  if(!activeChat){toast("ابتدا یک گفت‌وگو را انتخاب کنید.");return}
  if(!window.MediaRecorder){toast("ضبط صدا در این مرورگر پشتیبانی نمی‌شود.");return}
  try{
    const stream=await navigator.mediaDevices.getUserMedia({audio:true});
    const chatId=activeChat.id;recChunks=[];
    const rec=new MediaRecorder(stream);recorder=rec;
    rec.ondataavailable=e=>{if(e.data.size)recChunks.push(e.data)};
    rec.onstop=()=>{
      stream.getTracks().forEach(t=>t.stop());
      const type=(rec.mimeType||"audio/webm").split(";")[0];
      const ext=type.includes("ogg")?"ogg":type.includes("mp4")?"m4a":"webm";
      const blob=new Blob(recChunks,{type});
      recorder=null;$("recordBtn").classList.remove("active");
      uploadChatFile(chatId,new File([blob],`voice.${ext}`,{type}));
    };
    rec.start();$("recordBtn").classList.add("active");
    toast("ضبط شروع شد؛ برای ارسال دوباره روی میکروفون بزنید.");
  }catch(err){toast("برای ضبط پیام صوتی باید اجازه میکروفون بدهید.")}
};
$("searchBtn").onclick=openSearch;
$("botCommandsBtn")?.addEventListener("click",openBotCommands);
$("backToChannelBtn")?.addEventListener("click",()=>{if(lastChannelChat)selectChat(lastChannelChat)});
async function openBotCommands(){
  const peer=activeChat?.kind==="direct"?directPeer(activeChat):null;if(!peer?.is_bot)return;
  try{
    const data=await api(`/api/bots/${encodeURIComponent(peer.username)}/commands`);
    const commands=data.commands||[];
    openModal(`<h2>دستورات @${escapeHtml(data.username)}</h2><p>${escapeHtml(data.description||"دستورات این بات")}</p><div class="bot-command-list">${commands.length?commands.map(c=>`<button class="bot-command" data-command="/${escapeHtml(c.command)}"><b>/${escapeHtml(c.command)}</b><small>${escapeHtml(c.description)}</small></button>`).join(""):`<p>این بات هنوز دستوری ثبت نکرده است.</p>`}</div>`,()=>{
      document.querySelectorAll("[data-command]").forEach(b=>b.onclick=()=>{$("messageInput").value=b.dataset.command+" ";closeModal();$("messageInput").focus()});
    });
  }catch(e){toast(e.message)}
}
$("pinBar").onclick=e=>{if(e.target.id==="pinClear")return;if(activeChat?.pinned_message_id)jumpToMessage(activeChat.pinned_message_id)};
$("pinClear").onclick=async e=>{
  e.stopPropagation();
  if(!activeChat)return;
  try{await api(`/api/chats/${activeChat.id}/pin`,{method:"DELETE"})}catch(err){toast(err.message)}
};
$("messageList").addEventListener("scroll",async()=>{
  const list=$("messageList");
  if(list.scrollTop>60||loadingOlder||!activeChat||!oldestId)return;
  loadingOlder=true;
  try{
    const older=await api(`/api/chats/${activeChat.id}/messages?before_id=${oldestId}`);
    if(!older.length){oldestId=0;return}
    const prevHeight=list.scrollHeight;
    const frag=document.createDocumentFragment();
    for(const m of older){messageCache.set(m.id,m);frag.appendChild(buildMessage(m))}
    list.insertBefore(frag,list.firstChild);
    oldestId=older[0].id;
    list.scrollTop=list.scrollHeight-prevHeight;
  }catch(e){/* ignore; user can scroll again */}
  finally{loadingOlder=false}
});

function openSearch(){
  if(!activeChat){toast("ابتدا یک گفت‌وگو را انتخاب کنید.");return}
  openModal(`<h2>جستجو در گفت‌وگو</h2><input id="searchInChat" placeholder="حداقل ۲ حرف…"><div id="searchResults" class="search-results"></div>`,()=>{
    const input=$("searchInChat");input.focus();
    let timer=null;
    input.oninput=()=>{clearTimeout(timer);timer=setTimeout(()=>runSearch(input.value),300)};
  });
}
async function runSearch(q){
  const box=$("searchResults");if(!box)return;
  if(q.trim().length<2){box.innerHTML="";return}
  try{
    const res=await api(`/api/chats/${activeChat.id}/search?q=${encodeURIComponent(q.trim())}`);
    box.innerHTML=res.length?res.map(m=>`<button class="search-hit" data-jump="${m.id}"><b>${escapeHtml(m.sender?.display_name||"")}</b><span>${escapeHtml((m.body||"📎 پیوست").slice(0,120))}</span><small>${m.created_at?new Date(m.created_at).toLocaleDateString("fa-IR"):""}</small></button>`).join(""):"<p>نتیجه‌ای پیدا نشد.</p>";
    box.querySelectorAll("[data-jump]").forEach(b=>b.onclick=()=>{closeModal();jumpToMessage(Number(b.dataset.jump))});
  }catch(e){toast(e.message)}
}

function inviteUrl(code){return `${location.origin}${location.pathname}#join=${code}`}
async function setPrefs(chatId,body){
  try{
    await api(`/api/chats/${chatId}/prefs`,{method:"PATCH",body:JSON.stringify(body)});
    await refreshData();
    activeChat=chats.find(c=>c.id===chatId)||activeChat;
    renderPinBar();renderSubtitle();renderChats();
  }catch(e){toast(e.message)}
}
async function openChatInfo(){
  if(!activeChat){toast("ابتدا یک گفت‌وگو را انتخاب کنید.");return}
  const chat=activeChat;
  let members=[];
  try{members=await api(`/api/chats/${chat.id}/members`)}catch(e){toast(e.message);return}
  const manage=!!chat.can_manage&&chat.kind!=="direct";
  const rows=members.map(m=>`<div class="admin-user"><span><b>${escapeHtml(m.user.display_name)} ${verified(m.user)}</b><br><small>@${escapeHtml(m.user.username)}${m.creator?" · سازنده":""}${m.user.is_bot?" · 🤖":""}</small>${rankChip(m.user)}</span>${manage&&!m.creator&&m.user.id!==me.id?`<button data-kick="${m.user.id}">حذف</button><button data-ban="${m.user.id}">مسدود</button>`:""}</div>`).join("");
  openModal(`<h2>${escapeHtml(chat.name)}</h2><p class="tagline">${escapeHtml(chat.description||"")}</p>
    <div class="prefs-row"><button id="prefPin">${chat.pinned?"📌 برداشتن سنجاق":"📌 سنجاق کردن"}</button><button id="prefMute">${chat.muted?"🔔 روشن کردن اعلان":"🔕 بی‌صدا کردن"}</button></div>
    ${chat.e2ee_enabled?`<p class="security-note">🔒 رمزنگاری سرتاسری روشن است. متن پیام‌ها روی سرور قابل خواندن نیست؛ پیوست‌ها و پیش‌نمایش لینک در این حالت غیرفعال‌اند.</p>`:`<div class="prefs-row"><button id="enableE2EE">🔒 فعال‌سازی رمزنگاری سرتاسری</button></div>`}
    ${manage?`<div class="prefs-row"><button id="makeInvite">🔗 ساخت لینک دعوت</button></div><div id="inviteBox" class="invite-box">${chat.invite_code?escapeHtml(inviteUrl(chat.invite_code)):""}</div><label>افزودن عضو با یوزرنیم</label><input id="addMemberName" placeholder="مثلاً Nima"><button class="primary wide" id="addMemberBtn">افزودن</button>`:""}
    <h3>اعضا (${members.length})</h3><div class="members-list">${rows}</div>`,()=>{
    $("prefPin").onclick=()=>setPrefs(chat.id,{pinned:!chat.pinned}).then(()=>openChatInfo());
    $("prefMute").onclick=()=>setPrefs(chat.id,{muted:!chat.muted}).then(()=>openChatInfo());
    $("enableE2EE")?.addEventListener("click",async()=>{try{await ensureE2EEIdentity();await api(`/api/chats/${chat.id}/e2ee/enable`,{method:"POST"});chat.e2ee_enabled=true;await refreshData();activeChat=chats.find(c=>c.id===chat.id)||chat;closeModal();await selectChat(activeChat);toast("رمزنگاری سرتاسری فعال شد.")}catch(e){toast(e.message)}});
    if(manage){
      $("makeInvite").onclick=async()=>{try{const r=await api(`/api/chats/${chat.id}/invite`,{method:"POST"});chat.invite_code=r.code;$("inviteBox").textContent=inviteUrl(r.code);toast("لینک دعوت ساخته شد.")}catch(e){toast(e.message)}};
      $("addMemberBtn").onclick=async()=>{try{await api(`/api/chats/${chat.id}/members`,{method:"POST",body:JSON.stringify({username:$("addMemberName").value.trim()})});toast("عضو اضافه شد.");openChatInfo()}catch(e){toast(e.message)}};
      document.querySelectorAll("[data-kick]").forEach(b=>b.onclick=async()=>{try{await api(`/api/chats/${chat.id}/members/${b.dataset.kick}`,{method:"DELETE"});await refreshData();openChatInfo()}catch(e){toast(e.message)}});
      document.querySelectorAll("[data-ban]").forEach(b=>b.onclick=async()=>{try{await api(`/api/chats/${chat.id}/bans/${b.dataset.ban}`,{method:"POST"});await refreshData();openChatInfo()}catch(e){toast(e.message)}});
    }
  });
}
async function joinFromHash(){
  const m=location.hash.match(/^#join=(.+)$/);
  if(!m)return;
  history.replaceState(null,"",location.pathname);
  try{
    const c=await api(`/api/join/${encodeURIComponent(m[1])}`,{method:"POST"});
    await refreshData();
    await selectChat(c.id);
    toast("به گفت‌وگو پیوستید.");
  }catch(e){toast(e.message)}
}
(function waitForLoginThenJoin(){
  if(!location.hash.startsWith("#join="))return;
  const t=setInterval(()=>{if(me){clearInterval(t);joinFromHash()}},300);
}());
