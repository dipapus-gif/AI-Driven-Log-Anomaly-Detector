// Desktop shell for the Log Anomaly Detector web platform.
//
// Flow: a native sign-in screen (login.html) signs in with the same username and password as the
// website (POST /api/login), keeps the session cookie, and then opens the site's dashboard in this
// window with a space theme layered on top. The server address is built in (config.js), so there is
// nothing to type or change in the app. The app stays on that server and sends every other link to
// the system browser.
const { app, BrowserWindow, Menu, ipcMain, shell, session } = require("electron");
const fs = require("fs");
const path = require("path");
const { SERVER: BUILT_IN_SERVER } = require("./config");
const { normalizeServer, classifyLoginResponse, networkMessage } = require("./lib");

const LOGIN_PAGE = path.join(__dirname, "login.html");

// The server comes from config.js. LOG_ANOMALY_SERVER (an environment variable) overrides it,
// which is handy for trying a copy that runs on this computer.
const checkedServer = normalizeServer(process.env.LOG_ANOMALY_SERVER || BUILT_IN_SERVER);
const SERVER = checkedServer.server || "";
const SERVER_PROBLEM = checkedServer.error || "";
const SERVER_HOST = SERVER ? new URL(SERVER).host : "";

const configFile = () => path.join(app.getPath("userData"), "config.json");
let win = null;

// ---- settings (only the last username; never the password) ---------------------------------------

function readUsername() {
  try {
    const c = JSON.parse(fs.readFileSync(configFile(), "utf8"));
    return typeof c.username === "string" ? c.username : "";
  } catch { return ""; }
}
function writeUsername(username) {
  fs.mkdirSync(path.dirname(configFile()), { recursive: true });
  fs.writeFileSync(configFile(), JSON.stringify({ username }));
}

// ---- talking to the server -------------------------------------------------------------------

// Uses the window's own cookie jar, so the session cookie from /api/login is what the dashboard sees.
function api(route, init = {}) {
  return session.defaultSession.fetch(SERVER + route, { credentials: "include", signal: AbortSignal.timeout(15000), ...init });
}

async function login(username, password) {
  if (!SERVER) return { error: SERVER_PROBLEM };
  let res;
  try {
    res = await api("/api/login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
  } catch (error) { return { error: networkMessage(error, SERVER) }; }

  const contentType = res.headers.get("content-type") || "";
  let body = null;
  if (/json/i.test(contentType)) { try { body = await res.json(); } catch { body = null; } }
  if (!res.ok) {
    return { error: classifyLoginResponse({ status: res.status, contentType, detail: body && typeof body.detail === "string" ? body.detail : "" }) };
  }
  if (!body || typeof body.user !== "string") return { error: "The server does not look like a Log Anomaly Detector." };
  return { ok: true };
}

// ---- windows and pages --------------------------------------------------------------------------

function showLogin(query = {}) { return win.loadFile(LOGIN_PAGE, { query }); }
function openSite() { return win.loadURL(SERVER); }

async function start() {
  if (!SERVER) return showLogin();
  try {
    const res = await api("/api/session");
    if (res.ok) return openSite();   // still signed in from last time
    return showLogin();
  } catch { return showLogin({ failed: "1" }); }
}

async function signOut() {
  if (SERVER) {
    try { await api("/api/logout", { method: "POST" }); } catch { /* offline: just clear locally */ }
    try { await session.defaultSession.clearStorageData({ origin: SERVER, storages: ["cookies"] }); } catch { /* ignore */ }
  }
  return showLogin();
}

// Layer the space look over the website: a still night-sky photo behind the page plus recolored,
// frosted-glass panels. The photo is inlined into the CSS because the website cannot load local files.
function dataUri(file, mime) {
  try { return `data:${mime};base64,` + fs.readFileSync(path.join(__dirname, "assets", file)).toString("base64"); } catch { return ""; }
}
const THEME_CSS = fs.readFileSync(path.join(__dirname, "space-theme.css"), "utf8")
  .replace("__SPACE_BG__", dataUri("space-dashboard.jpg", "image/jpeg"));

function themeSite() {
  const url = win && win.webContents.getURL();
  if (!SERVER || !url || !url.startsWith(SERVER)) return;
  win.webContents.insertCSS(THEME_CSS).catch(() => {});
  // The look is always dark.
  win.webContents.executeJavaScript(`document.documentElement.setAttribute("data-theme", "dark")`).catch(() => {});
}

function createWindow() {
  win = new BrowserWindow({
    width: 1360, height: 880, minWidth: 900, minHeight: 600, title: "Log Anomaly Detector",
    backgroundColor: "#05030d", show: false,
    webPreferences: { preload: path.join(__dirname, "preload.js"), contextIsolation: true, nodeIntegration: false, sandbox: true },
  });
  win.once("ready-to-show", () => win.show());

  // Stay on the server (or the local sign-in page); everything else opens in the browser.
  win.webContents.on("will-navigate", (event, target) => {
    if (target.startsWith("file://")) return;
    if (SERVER && new URL(target).origin === SERVER) return;
    event.preventDefault();
    if (/^https?:/.test(target)) shell.openExternal(target);
  });
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https?:/.test(url)) shell.openExternal(url);
    return { action: "deny" };
  });
  win.webContents.on("did-finish-load", themeSite);
  win.webContents.on("did-fail-load", (_event, code, _description, url, isMainFrame) => {
    if (!isMainFrame || code === -3 || String(url).startsWith("file:")) return;   // -3 means the load was cancelled
    showLogin({ failed: "1" });
  });
  start();
}

// ---- messages from the sign-in page --------------------------------------------------------

// Only the local sign-in page may use these; the website never can.
function fromSignInPage(event) {
  try {
    const url = new URL(event.senderFrame.url);
    return url.protocol === "file:" && path.basename(decodeURIComponent(url.pathname)) === "login.html";
  } catch { return false; }
}

ipcMain.handle("get-config", (event) =>
  fromSignInPage(event)
    ? { username: readUsername(), host: SERVER_HOST, problem: SERVER_PROBLEM }
    : { username: "", host: "", problem: "" });

ipcMain.handle("login", async (event, credentials) => {
  if (!fromSignInPage(event)) return { error: "Not allowed." };
  const { username, password } = credentials || {};
  const name = String(username || "").trim();
  if (!name || !password) return { error: "Enter your username and password." };
  const result = await login(name, String(password));
  if (!result.ok) return result;
  writeUsername(name);
  openSite();
  return { ok: true };
});

// "Create an account or reset password": the website's own pages handle those.
ipcMain.handle("open-site", (event) => {
  if (!fromSignInPage(event)) return { error: "Not allowed." };
  if (!SERVER) return { error: SERVER_PROBLEM };
  openSite();
  return { ok: true };
});

// ---- menu and app lifecycle ----------------------------------------------------------------

function buildMenu() {
  Menu.setApplicationMenu(Menu.buildFromTemplate([
    { label: "App", submenu: [
      { label: "Sign out", click: () => win && signOut() },
      { label: "Reload", accelerator: "CmdOrCtrl+R", click: () => win && win.reload() },
      { type: "separator" }, { role: "quit" } ] },
    { role: "editMenu" },
    { label: "View", submenu: [{ role: "resetZoom" }, { role: "zoomIn" }, { role: "zoomOut" }, { role: "togglefullscreen" }] },
  ]));
}

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on("second-instance", () => { if (win) { if (win.isMinimized()) win.restore(); win.focus(); } });
  app.whenReady().then(() => {
    // The dashboard needs no camera, microphone, location or notifications.
    session.defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
    buildMenu();
    createWindow();
    app.on("activate", () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });
  });
  app.on("window-all-closed", () => { if (process.platform !== "darwin") app.quit(); });
}
