// app/webauthn/pinDialog.js

/**
 * PIN Entry Strategies for FIDO2 Security Keys
 *
 * Two strategies for collecting the user's security key PIN, tried in order:
 *
 * Strategy A ("pre-collect"): Collect PIN upfront via a standalone BrowserWindow
 *   BEFORE spawning fido2-tools. Most robust — no race with page navigation.
 *   Uses contextIsolation: true so the PIN is never exposed to page JS.
 *
 * Strategy C ("modal-dialog"): Fallback — BrowserWindow modal attached to
 *   the parent window. Same security properties as A (isolated context).
 *   Known issue: may flash and close during page transitions.
 */

const { BrowserWindow, ipcMain } = require("electron");
const path = require("node:path");

let activePinPromise = null;

/**
 * Strategy A: Pre-collect PIN via standalone BrowserWindow.
 * Shows an independent (non-modal) window that stays on top.
 * Called BEFORE spawning fido2-tools so there's no race.
 *
 * @param {BrowserWindow|null} parentWindow
 * @returns {Promise<string>}
 */
function requestPinPreCollect(parentWindow) {
  return new Promise((resolve, reject) => {
    const win = new BrowserWindow({
      width: 400,
      height: 250,
      modal: false,
      frame: true,
      parent: null,
      show: true, // Show immediately
      resizable: true,
      alwaysOnTop: true,
      autoHideMenuBar: true,
      title: "Security Key PIN",
      webPreferences: {
        preload: path.join(__dirname, "pinDialogPreload.js"),
        contextIsolation: true,
        nodeIntegration: false,
        sandbox: true,
      },
    });

    let settled = false;

    // ... (rest of the code omitted for brevity but I will include it)
    const onSubmit = (_event, pin) => {
      if (settled) return;
      settled = true;
      cleanup();
      win.close();
      console.info("[WEBAUTHN:PIN] Strategy A: PIN submitted");
      resolve(pin);
    };

    const onCancel = () => {
      if (settled) return;
      settled = true;
      cleanup();
      win.close();
      console.info("[WEBAUTHN:PIN] Strategy A: cancelled");
      reject(new Error("PIN entry cancelled"));
    };

    const cleanup = () => {
      ipcMain.removeListener("webauthn:pin-submit", onSubmit);
      ipcMain.removeListener("webauthn:pin-cancel", onCancel);
    };

    ipcMain.on("webauthn:pin-submit", onSubmit);
    ipcMain.on("webauthn:pin-cancel", onCancel);

    win.on("closed", () => {
      if (!settled) {
        settled = true;
        cleanup();
        reject(new Error("PIN entry cancelled"));
      }
    });

    win.webContents.on("did-finish-load", () => {
      win.focus();
    });

    win.loadFile(path.join(__dirname, "pinDialog.html"));
  });
}

/**
 * Strategy C: Original modal BrowserWindow approach.
 * Opens a modal dialog attached to the parent window.
 *
 * @param {BrowserWindow|null} parentWindow
 * @returns {Promise<string>}
 */
function requestPinModal(parentWindow) {
  console.info("[WEBAUTHN:PIN] Strategy C (modal-dialog): showing modal PIN window");
  return new Promise((resolve, reject) => {
    const win = new BrowserWindow({
      width: 380,
      height: 220,
      modal: true,
      frame: true,
      parent: parentWindow,
      show: false,
      resizable: false,
      autoHideMenuBar: true,
      title: "Security Key PIN",
      webPreferences: {
        preload: path.join(__dirname, "pinDialogPreload.js"),
        contextIsolation: true,
        nodeIntegration: false,
        sandbox: true,
      },
    });

    let settled = false;

    const onSubmit = (_event, pin) => {
      if (settled) return;
      settled = true;
      cleanup();
      win.close();
      console.info("[WEBAUTHN:PIN] Strategy C: PIN submitted");
      resolve(pin);
    };

    const onCancel = () => {
      if (settled) return;
      settled = true;
      cleanup();
      win.close();
      console.info("[WEBAUTHN:PIN] Strategy C: cancelled");
      reject(new Error("PIN entry cancelled"));
    };

    const cleanup = () => {
      ipcMain.removeListener("webauthn:pin-submit", onSubmit);
      ipcMain.removeListener("webauthn:pin-cancel", onCancel);
    };

    ipcMain.on("webauthn:pin-submit", onSubmit);
    ipcMain.on("webauthn:pin-cancel", onCancel);

    win.on("closed", () => {
      if (!settled) {
        settled = true;
        cleanup();
        reject(new Error("PIN entry cancelled"));
      }
    });

    win.once("ready-to-show", () => {
      win.show();
    });
    win.loadFile(path.join(__dirname, "pinDialog.html"));
  });
}

/**
 * Orchestrates PIN collection: tries Strategy A then C as fallback.
 *
 * @param {WebContents} sender - Sender's webContents
 * @returns {Promise<string>} The collected PIN
 */
async function collectPin(sender) {
  if (activePinPromise) {
    console.info("[WEBAUTHN:PIN] Reusing existing PIN collection promise");
    return activePinPromise;
  }

  const parentWindow = BrowserWindow.fromWebContents(sender);
  activePinPromise = (async () => {
    try {
      return await requestPinPreCollect(parentWindow);
    } catch (err) {
      if (err.message === "PIN entry cancelled") {
        throw err;
      }
      console.info("[WEBAUTHN:PIN] Strategy A failed, falling back to Strategy C (modal)");
      return requestPinModal(parentWindow);
    } finally {
      activePinPromise = null;
    }
  })();

  return activePinPromise;
}

module.exports = { collectPin, requestPinPreCollect, requestPinModal };
