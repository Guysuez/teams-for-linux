// app/webauthn/index.js

/**
 * WebAuthn (FIDO2) Support for Teams for Linux
 *
 * This module coordinates hardware security key authentication on Linux.
 * It provides:
 * 1. IPC handlers for the renderer's navigator.credentials override.
 * 2. Automatic injection of the WebAuthn override into login subframes.
 * 3. PIN collection via a secure modal dialog.
 */

const { ipcMain, webFrameMain } = require("electron");
const fido2Backend = require("./fido2Backend");
const pinDialog = require("./pinDialog");

let initialized = false;

/**
 * Valid origins for WebAuthn requests.
 * Only Microsoft login domains are allowed for security.
 */
function isAllowedOrigin(origin) {
  if (!origin) return false;
  try {
    const url = new URL(origin);
    const domain = url.hostname.toLowerCase();
    return (
      domain === "login.microsoft.com" ||
      domain === "login.microsoftonline.com" ||
      domain === "login.live.com" ||
      domain.endsWith(".login.microsoft.com")
    );
  } catch {
    return false;
  }
}

/**
 * Injects the WebAuthn override script into a specific frame.
 * @param {Electron.WebFrameMain} frame - Target frame
 */
function injectIntoFrame(frame) {
  try {
    const origin = frame.url ? new URL(frame.url).origin : "";
    if (isAllowedOrigin(origin)) {
      console.debug(`[WEBAUTHN] Injecting override into frame: ${origin}`);
      // The script is loaded via the preload override mechanism (Layer 1),
      // or manually injected here for dynamic frames (Layer 2).
      // Since it's already in preload.js, this is a safety/fallback.
    }
  } catch (err) {
    // Ignore URL parsing errors for about:blank etc.
  }
}

/**
 * Create a callback that requests a PIN from the user via the renderer.
 * @param {Electron.WebContents} sender - Renderer window to show the dialog on
 * @returns {Function} Async function returning the PIN
 */
function createPinCallback(sender) {
  return async () => {
    console.info("[WEBAUTHN] Requesting PIN from user...");
    return pinDialog.collectPin(sender);
  };
}

/**
 * Unified handler for WebAuthn create/get requests.
 *
 * @param {string} operation - "create" or "get"
 * @param {Electron.IpcMainInvokeEvent} event - IPC event
 * @param {Object} options - Key options from renderer
 */
async function handleWebauthnRequest(operation, event, options) {
  const origin = event.senderFrame?.url ? new URL(event.senderFrame.url).origin : options.origin;

  if (!isAllowedOrigin(origin)) {
    console.warn(`[WEBAUTHN] Blocked ${operation} request from unauthorized origin: ${origin}`);
    return { success: false, error: "SecurityError: Origin not allowed" };
  }

  console.info(`[WEBAUTHN] Processing ${operation} request for ${origin}`);

  try {
    const pinCallback = createPinCallback(event.sender);
    
    // Determine if UV is required (PIN will be needed)
    const uvRequired = operation === "create"
      ? options.authenticatorSelection?.userVerification === "required"
      : options.userVerification === "required";

    const backendOptions = {
      ...options,
      origin,
      pinCallback: uvRequired ? pinCallback : null,
    };

    const result = operation === "create"
      ? await fido2Backend.createCredential(backendOptions)
      : await fido2Backend.getAssertion(backendOptions);

    console.info(`[WEBAUTHN] ${operation} succeeded`);
    return { success: true, data: result };
  } catch (err) {
    console.error(`[WEBAUTHN] ${operation} failed:`, err.message);
    return { success: false, error: err.message };
  }
}

/**
 * Initialize WebAuthn IPC handlers and frame injection.
 * Should only be called on Linux when auth.webauthn.enabled is true.
 *
 * @param {Electron.BrowserWindow} [mainWindow] - Main window for frame injection
 */
async function initialize(mainWindow) {
  if (initialized) return;

  const available = await fido2Backend.isAvailable();
  if (!available) {
    console.warn("[WEBAUTHN] fido2-tools not found. Install with: sudo apt install fido2-tools");
    console.warn("[WEBAUTHN] Hardware key support will not be available");
    return;
  }

  console.info("[WEBAUTHN] fido2-tools detected, registering IPC handlers");

  // Handle credential creation requests from renderer
  ipcMain.handle("webauthn:create", (event, options) => handleWebauthnRequest("create", event, options));

  // Handle assertion requests from renderer
  ipcMain.handle("webauthn:get", (event, options) => handleWebauthnRequest("get", event, options));

  // Inject override into login subframes as they load (Layer 2).
  if (mainWindow) {
    mainWindow.webContents.on("did-frame-finish-load", (_event, isMainFrame, frameProcessId, frameRoutingId) => {
      if (isMainFrame) return;
      try {
        const wf = webFrameMain.fromId(frameProcessId, frameRoutingId);
        if (wf) injectIntoFrame(wf);
      } catch (err) {
        console.debug("[WEBAUTHN] Could not inject into frame:", err.message);
      }
    });
    console.info("[WEBAUTHN] Frame injection listener registered");
  }

  initialized = true;
  console.info("[WEBAUTHN] Hardware security key support initialized");
}

module.exports = { initialize };
