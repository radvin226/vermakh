const { app, BrowserWindow, shell } = require("electron");
const { spawn } = require("child_process");
const path = require("path");
let backend;
function createWindow(){
  const win = new BrowserWindow({width:1500,height:950,minWidth:900,minHeight:650,backgroundColor:"#030914",autoHideMenuBar:true,webPreferences:{contextIsolation:true,nodeIntegration:false}});
  win.loadURL("http://127.0.0.1:8000");
  win.webContents.setWindowOpenHandler(({url})=>{shell.openExternal(url);return {action:"deny"}});
}
app.whenReady().then(()=>{
  const root=path.resolve(__dirname,"..");
  const py=process.platform==="win32" ? path.join(root,"backend",".venv","Scripts","python.exe") : path.join(root,"backend",".venv","bin","python");
  backend=spawn(py,["-m","uvicorn","backend.app.main:app","--host","127.0.0.1","--port","8000"],{cwd:root,stdio:"ignore"});
  setTimeout(createWindow,1800);
});
app.on("before-quit",()=>{if(backend)backend.kill()});
