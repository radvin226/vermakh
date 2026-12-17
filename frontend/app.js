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
function initials(name){return (name||"W").trim().slice(0,1).toUpperCase()}
function avatarHtml(user,cls="avatar"){if(user?.avatar_url)return `<div class="${cls}"><img src="${user.avatar_url}" alt=""></div>`;return `<div class="${cls}">${escapeHtml(initials(user?.display_name||user?.username))}</div>`}
function escapeHtml(value){return String(value??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function verified(user){return user?.verified?'<span class="verified-badge" title="حساب تأییدشده" aria-label="حساب تأییدشده"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="11" fill="currentColor"/><path d="m6.8 12.2 3.2 3.1 7.3-7.1" fill="none" stroke="#fff" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg></span>':""}
function isAdmin(){return !!me?.is_admin}

async function startApp(){
  try{
    me=await api("/api/me");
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
  chats.forEach(chat=>{
    const row=document.createElement("button");row.className="chat-row"+(activeChat?.id===chat.id?" selected":"");
    const symbol=chat.kind==="channel"?"◈":chat.kind==="direct"?"◉":chat.kind==="court"?"⚖":"♧";
    row.innerHTML=`<div class="avatar">${symbol}</div><div class="row-main"><b>${escapeHtml(chat.name)}</b><small>${escapeHtml(chat.last_message||chat.description||"هنوز پیامی نیست")}</small></div>`;
    row.onclick=()=>selectChat(chat.id);target.appendChild(row);
  });
}
function renderUsers(){
  const target=$("userItems");target.innerHTML="";
  users.filter(u=>u.id!==me?.id).forEach(user=>{
    const row=document.createElement("div");row.className="user-row";row.tabIndex=0;row.setAttribute("role","button");
    const online=onlineIds.has(user.id);
    const status=online?"آنلاین":(user.last_seen?`آخرین بازدید ${formatSeen(user.last_seen)}`:(user.tag||"کاربر ورماخ‌رسان"));
    row.innerHTML=`<div class="avatar-wrap">${avatarHtml(user)}<span class="status-dot${online?" on":""}"></span></div><div class="row-main"><b>${escapeHtml(user.display_name)} ${verified(user)}</b><small>${escapeHtml(status)}</small></div><button class="call-user-btn" title="تماس با ${escapeHtml(user.display_name)}" aria-label="تماس صوتی">☎</button>`;
    row.onclick=()=>openDm(user.username);
    row.onkeydown=e=>{if(e.key==="Enter")openDm(user.username)};
    row.querySelector(".call-user-btn").onclick=e=>{e.stopPropagation();chooseCallMode(user)};
    target.appendChild(row);
  });
}
function renderSelf(){
  $("detailAvatar").innerHTML=me.avatar_url?`<img src="${me.avatar_url}">`:escapeHtml(initials(me.display_name));
  $("detailName").innerHTML=`${escapeHtml(me.display_name)} ${verified(me)}`;
  $("detailTag").textContent=me.tag||"کاربر ورماخ‌رسان";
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
async function selectChat(id){
  const chat=chats.find(c=>c.id===id)||await api("/api/chats").then(a=>a.find(c=>c.id===id));
  if(!chat)return;
  activeChat=chat;selectedUser=null;
  document.querySelector(".app").classList.add("chat-open");
  const other=chat.kind==="direct"?directPeer(chat):null;
  $("chatTitle").innerHTML=chat.kind==="direct"&&other?`${escapeHtml(chat.name)} ${verified(other)}`:escapeHtml(chat.name);
  renderSubtitle();
  $("courtTools").classList.toggle("hidden",chat.kind!=="court");
  if(chat.kind==="court") loadCourtTools(chat.id);
  $("groupCallBtn").classList.toggle("hidden",chat.kind==="channel");
  $("chatAvatar").textContent=chat.kind==="channel"?"◈":chat.kind==="direct"?"◉":"♧";
  $("founderNotice").classList.toggle("hidden",!(other?.username==="Radvin"));
  $("messageList").innerHTML="";messageCache.clear();latestMsgId=0;lastReadSent=0;
  const msgs=await api(`/api/chats/${id}/messages`);
  const frag=document.createDocumentFragment();
  for(const m of msgs){messageCache.set(m.id,m);latestMsgId=Math.max(latestMsgId,m.id);frag.appendChild(buildMessage(m))}
  $("messageList").appendChild(frag);
  $("messageList").scrollTop=$("messageList").scrollHeight;
  renderChats();connectChatSocket(id);
}
function buildMessage(msg){
  const sender=msg.sender||{};const mine=sender.id===me?.id;
  const node=document.createElement("div");
  node.className="message"+(mine?" mine":"")+(msg.deleted?" deleted":"");
  node.dataset.id=msg.id;
  const time=msg.created_at?new Date(msg.created_at).toLocaleTimeString("fa-IR",{hour:"2-digit",minute:"2-digit"}):"";
  if(msg.deleted){
    node.innerHTML=`<div class="sender">${escapeHtml(sender.display_name||sender.username||"کاربر")}</div><div class="message-body muted-body">این پیام حذف شد.</div><div class="time">${time}</div>`;
    return node;
  }
  const reply=msg.reply_preview?`<div class="reply-preview">↪ ${escapeHtml(msg.reply_preview)}</div>`:"";
  const forwarded=msg.forwarded_from?`<div class="forwarded-label">↗ فوروارد شده از ${escapeHtml(msg.forwarded_from)}</div>`:"";
  const edited=msg.edited_at?`<span class="edited-tag">ویرایش‌شده</span>`:"";
  const ticks=mine?`<span class="ticks${msg.read_count>0?" seen":""}" title="${msg.read_count>0?"خوانده شد":"ارسال شد"}">${msg.read_count>0?"✓✓":"✓"}</span>`:"";
  const ownTools=mine?`<button data-edit="${msg.id}">ویرایش</button><button data-delete="${msg.id}">حذف</button>`:(isAdmin()?`<button data-delete="${msg.id}">حذف</button>`:"");
  node.innerHTML=`<div class="sender">${escapeHtml(sender.display_name||sender.username||"کاربر")} ${verified(sender)}</div>${forwarded}${reply}<div class="message-body">${escapeHtml(msg.body)}</div><div class="message-tools"><button data-reply="${msg.id}">پاسخ</button><button data-forward="${msg.id}">فوروارد</button>${ownTools}</div><div class="time">${time} ${edited} ${ticks}</div>`;
  node.querySelector("[data-reply]").onclick=()=>{replyTarget={id:msg.id,body:msg.body};$("replyBar").classList.remove("hidden");$("replyText").textContent=msg.body.slice(0,120);$("messageInput").focus()};
  node.querySelector("[data-forward]").onclick=()=>forwardMessage(msg);
  const ed=node.querySelector("[data-edit]");if(ed)ed.onclick=()=>editMessageModal(msg);
  const del=node.querySelector("[data-delete]");if(del)del.onclick=()=>deleteMessage(msg);
  return node;
}
function addMessage(msg){
  messageCache.set(msg.id,msg);latestMsgId=Math.max(latestMsgId,msg.id);
  const list=$("messageList");
  const nearBottom=list.scrollHeight-list.scrollTop-list.clientHeight<140;
  list.appendChild(buildMessage(msg));
  if(nearBottom||msg.sender?.id===me?.id)list.scrollTop=list.scrollHeight;
  markRead();
}
function applyMessageUpdate(msg){
  messageCache.set(msg.id,msg);
  const old=$("messageList").querySelector(`.message[data-id="${msg.id}"]`);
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
function editMessageModal(msg){
  const current=messageCache.get(msg.id)||msg;
  openModal(`<h2>ویرایش پیام</h2><textarea id="editBody" maxlength="4000">${escapeHtml(current.body)}</textarea><button class="primary wide" id="saveEdit">ذخیره</button>`,()=>{
    $("saveEdit").onclick=async()=>{try{const updated=await api(`/api/messages/${msg.id}`,{method:"PATCH",body:JSON.stringify({body:$("editBody").value})});closeModal();applyMessageUpdate(updated)}catch(e){toast(e.message)}};
  });
}
async function deleteMessage(msg){
  if(!confirm("این پیام حذف شود؟"))return;
  try{const updated=await api(`/api/messages/${msg.id}`,{method:"DELETE"});applyMessageUpdate(updated)}catch(e){toast(e.message)}
}
function connectChatSocket(id){
  if(chatSocket){chatSocket.onclose=null;chatSocket.close()}
  const ws=new WebSocket(`${wsBase()}/ws/chat/${id}?token=${encodeURIComponent(token)}`);
  chatSocket=ws;
  ws.onopen=()=>markRead();
  ws.onmessage=e=>{
    const data=JSON.parse(e.data);
    if(data.type==="message"){addMessage(data.message);if(data.message.sender?.id!==me?.id)notifyUser("پیام جدید",`${data.message.sender?.display_name||"کاربر"}: ${data.message.body}`)}
    else if(data.type==="message_edited"||data.type==="message_deleted")applyMessageUpdate(data.message);
    else if(data.type==="read_update"){if(data.user_id!==me?.id)markSeenUpTo(data.last_read_id)}
    else if(data.type==="error"||data.type==="moderation")toast(data.message);
    else if(data.type==="court_verdict")toast("حکم دادگاه صادر شد: "+data.verdict);
  };
  ws.onerror=()=>toast("اتصال زنده قطع شد؛ صفحه را تازه‌سازی کنید.");
}

async function openDm(username){
  try{const c=await api(`/api/dm/${encodeURIComponent(username)}`,{method:"POST"});await refreshData();await selectChat(c.id)}
  catch(e){toast(e.message)}
}
$("composer").addEventListener("submit",e=>{
  e.preventDefault();const body=$("messageInput").value.trim();if(!body)return;
  if(!chatSocket||chatSocket.readyState!==WebSocket.OPEN){toast("اتصال چت برقرار نیست.");return}
  chatSocket.send(JSON.stringify({body,reply_to_id:replyTarget?.id||null}));$("messageInput").value="";replyTarget=null;$("replyBar").classList.add("hidden");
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
$("chatInfoBtn").onclick=()=>{if(activeChat)toast(`${activeChat.name} · ${activeChat.members} عضو`)};
$("privacyBtn").onclick=()=>showView("settings");
$("newDmBtn").onclick=()=>openModal(`<h2>گفت‌وگوی جدید</h2><label>نام کاربری</label><input id="dmName" placeholder="مثلاً Nima"><button class="primary wide" id="dmGo">شروع گفت‌وگو</button>`,()=>{$("dmGo").onclick=()=>{const v=$("dmName").value.trim();if(v){closeModal();openDm(v)}}});
$("searchBox").oninput=()=>{
  const q=$("searchBox").value.toLowerCase();
  [...$("chatItems").children].forEach(el=>el.style.display=el.textContent.toLowerCase().includes(q)?"flex":"none");
  [...$("userItems").children].forEach(el=>el.style.display=el.textContent.toLowerCase().includes(q)?"flex":"none");
};
$("emojiBtn").onclick=()=>showEmojiPicker();
$("attachBtn").onclick=()=>toast("پیوست فایل در نسخه بعدی اضافه می‌شود.");


function showEmojiPicker(){
  const emojis="😀 😃 😄 😁 😆 😅 😂 🙂 🙃 😉 😊 😍 🥰 😘 😎 🤩 🥳 😭 😢 😡 🤔 🤗 🤝 👍 👎 👏 🙌 🙏 💪 ❤️ 🧡 💛 💚 💙 💜 🖤 🤍 💔 💯 🔥 ✨ ⭐ 🌟 ⚡ ☀️ 🌙 ☁️ 🌈 🎉 🎊 🎈 🎁 🏆 ⚽ 🏀 🎮 🎧 🎵 🎤 📷 📱 💻 🚀 🚗 ✈️ 🏠 📌 📎 ✅ ❌ ⚠️ 🔒 🔓 💬 💭 📢 🔔 🕒 📅 🍎 🍕 🍔 🍟 🍫 ☕ 🥤 🌹 🌸 🌺 🌻 🌷 🐱 🐶 🦁 🐼 🦊 🐸 🐵 🐧 🦋";
  openModal(`<h2>انتخاب ایموجی</h2><div class="emoji-grid">${emojis.split(" ").map(e=>`<button class="emoji-choice">${e}</button>`).join("")}</div>`,()=>{
    document.querySelectorAll(".emoji-choice").forEach(b=>b.onclick=()=>{$("messageInput").value+=b.textContent;$("messageInput").focus();closeModal()});
  });
}
function forwardMessage(msg){
  const targets=chats.filter(c=>c.id!==activeChat?.id);
  openModal(`<h2>فوروارد پیام</h2><p>${escapeHtml(msg.body.slice(0,180))}</p><label>انتخاب گفت‌وگو</label><select id="forwardTarget">${targets.map(c=>`<option value="${c.id}">${escapeHtml(c.name)}</option>`).join("")}</select><button class="primary wide" id="doForward">ارسال فوروارد</button>`,()=>{
    $("doForward").onclick=()=>{const dest=Number($("forwardTarget").value);const c=chats.find(x=>x.id===dest);if(!c)return;const ws=new WebSocket(`${wsBase()}/ws/chat/${dest}?token=${encodeURIComponent(token)}`);ws.onopen=()=>{ws.send(JSON.stringify({body:msg.body,forwarded_from:activeChat?.name||"گفت‌وگو"}));ws.close();closeModal();toast("پیام فوروارد شد.")};ws.onerror=()=>toast("فوروارد انجام نشد.")};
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
  if(view==="settings"){settingsModal();return}
  if(view==="admin"){adminModal();return}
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
  openModal(`<h2>تنظیمات</h2><label>پوسته برنامه</label><select id="theme"><option value="dark">تاریک</option><option value="light">روشن (آزمایشی)</option></select><label>حریم خصوصی</label><select id="privacy"><option value="everyone">همه کاربران</option><option value="contacts">فقط مخاطبان</option><option value="nobody">هیچ‌کس</option></select><label><input id="notify" type="checkbox" style="width:auto"> دریافت اعلان‌ها</label><button class="primary wide" id="saveSettings">ذخیره تنظیمات</button><hr style="border-color:#173653;margin:20px 0"><h2>تغییر رمز عبور</h2><label>رمز فعلی</label><input type="password" id="oldPass"><label>رمز جدید (حداقل ۸ کاراکتر)</label><input type="password" id="newPass"><button class="primary wide" id="changePass">تغییر رمز</button>`,()=>{
    $("theme").value=s.theme||"dark";$("privacy").value=s.privacy||"everyone";$("notify").checked=s.notifications!==false;
    $("saveSettings").onclick=async()=>{try{if($("notify").checked&&"Notification" in window&&Notification.permission==="default")await Notification.requestPermission();me=await api("/api/profile",{method:"PATCH",body:JSON.stringify({settings:{theme:$("theme").value,privacy:$("privacy").value,notifications:$("notify").checked}})});if($("notify").checked)enablePush().catch(()=>{});closeModal();toast("تنظیمات ذخیره شد.")}catch(e){toast(e.message)}};
    $("changePass").onclick=async()=>{try{await api("/api/auth/change-password",{method:"POST",body:JSON.stringify({old_password:$("oldPass").value,new_password:$("newPass").value})});toast("رمز عبور تغییر کرد.")}catch(e){toast(e.message)}};
  });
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
$("mobileBack").onclick=()=>{document.querySelector(".app").classList.remove("chat-open");if(chatSocket){chatSocket.close();chatSocket=null}};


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

document.addEventListener("visibilitychange",()=>{if(!document.hidden)markRead()});
