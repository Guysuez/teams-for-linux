// app/webauthn/fido2Backend.js

/**
 * Hardware FIDO2 key backend via libfido2 CLI tools.
 * Requires system package: fido2-tools (fido2-token, fido2-cred, fido2-assert).
 *
 * Adapted from electron-webauthn-linux (Apache 2.0, Copyright nicholascross).
 * Used under GPLv3 per Apache 2.0 compatibility.
 */

const { execFile, spawn } = require("node:child_process");
const { createHash } = require("node:crypto");
const { promisify } = require("node:util");
const { encode: cborEncode } = require("cbor-x");
const { base64urlEncode, base64urlDecode, generateClientDataJSON, sanitizeForFido2 } = require("./helpers");

const execFileAsync = promisify(execFile);

// Queue to serialize access to the hardware security key
let deviceAccessQueue = Promise.resolve();

/**
 * Run a fido2 command with stdin input and explicit PIN support (-p).
 *
 * @param {string} cmd - Command to run
 * @param {string[]} baseArgs - Base command arguments (without device or -p)
 * @param {string} device - Device path
 * @param {string[]} inputLines - Stdin header lines
 * @param {string[]} credIds - Credential IDs for assertion
 * @param {number} timeoutMs - Process timeout in milliseconds
 * @param {string|null} pin - PIN string, or null if no PIN needed
 */
function spawnFido2(cmd, baseArgs, device, inputLines, credIds, timeoutMs, pin = null) {
  const run = () => {
    const finalArgs = [...baseArgs];
    if (pin !== null) {
      finalArgs.push("-p");
    }
    finalArgs.push(device);
    
    const trimmedPin = pin ? pin.trim() : null;
    const allLines = [...inputLines];
    if (trimmedPin !== null) {
      allLines.push(trimmedPin);
    }
    
    if (credIds && credIds.length > 0) {
      allLines.push(...credIds);
    }
    
    const input = allLines.join("\n") + "\n";

    return new Promise((resolve, reject) => {
      const proc = spawn(cmd, finalArgs);
      let stdout = "";
      let stderr = "";
      let rejected = false;

      const timeout = setTimeout(() => {
        if (!rejected) {
          rejected = true;
          proc.kill("SIGKILL");
          reject(new Error(`${cmd} timed out after ${timeoutMs}ms`));
        }
      }, timeoutMs);

      proc.stdout.on("data", (data) => {
        stdout += data.toString();
      });

      proc.stderr.on("data", (data) => {
        const chunk = data.toString();
        stderr += chunk;
      });

      proc.on("close", (code) => {
        clearTimeout(timeout);
        if (rejected) return;
        if (code === 0) {
          resolve({ stdout });
        } else {
          const errorMsg = `${cmd} exited with code ${code}: ${stderr.trim()}`;
          reject(new Error(errorMsg));
        }
      });

      proc.on("error", (err) => {
        clearTimeout(timeout);
        if (!rejected) reject(err);
      });

      proc.stdin.write(input);
      proc.stdin.end();
    });
  };

  const currentTask = deviceAccessQueue.then(run);
  deviceAccessQueue = currentTask.catch(() => {}); // continue queue on error
  return currentTask;
}

/**
 * Check if a command exists on the system PATH.
 */
async function commandExists(cmd) {
  try {
    await execFileAsync("which", [cmd]);
    return true;
  } catch {
    return false;
  }
}

/**
 * Check if all three fido2-tools binaries are available.
 * @returns {Promise<boolean>}
 */
async function isAvailable() {
  const [hasCred, hasAssert, hasToken] = await Promise.all([
    commandExists("fido2-cred"),
    commandExists("fido2-assert"),
    commandExists("fido2-token"),
  ]);
  return hasCred && hasAssert && hasToken;
}

/**
 * Discover connected FIDO2 USB devices.
 * @returns {Promise<string[]>} Array of device paths
 */
async function discoverDevices() {
  try {
    const { stdout } = await execFileAsync("fido2-token", ["-L"]);
    // fido2-token -L output: "/dev/hidraw11: vendor=0x1050, product=0x0407 (...)"
    // The device path has a trailing colon that must be stripped.
    return stdout
      .trim()
      .split("\n")
      .filter((line) => line.length > 0)
      .map((line) => {
        const match = line.match(/^(\/dev\/\S+?):/);
        return match ? match[1] : null;
      })
      .filter(Boolean);
  } catch (err) {
    return [];
  }
}

/**
 * Resolve the first connected FIDO2 device, or throw.
 * @returns {Promise<string>} Device path
 */
async function resolveDevice() {
  const devices = await discoverDevices();
  if (devices.length === 0) {
    throw new Error("NotAllowedError: No FIDO2 hardware device found. Plug in your security key and try again.");
  }
  return devices[0];
}

/**
 * Map a COSE algorithm number to fido2-cred type string.
 */
function coseAlgToFido2Type(alg) {
  const map = { [-7]: "es256", [-35]: "es384", [-257]: "rs256", [-8]: "eddsa" };
  return map[alg] || null;
}

/**
 * Prepare clientDataJSON and its SHA-256 hash.
 */
function prepareClientData(type, challenge, origin) {
  const challengeBytes = base64urlDecode(challenge);
  const clientDataJSON = generateClientDataJSON(type, challengeBytes, origin);
  const clientDataHash = createHash("sha256").update(clientDataJSON).digest();
  return { clientDataJSON, clientDataHash };
}

/**
 * Select best algorithm or default to ES256 (-7).
 */
function selectAlgorithm(pubKeyCredParams, args) {
  if (!pubKeyCredParams || pubKeyCredParams.length === 0) {
    return -7;
  }
  for (const param of pubKeyCredParams) {
    const fido2Type = coseAlgToFido2Type(param.alg);
    if (fido2Type) {
      args.push("-t", fido2Type);
      return param.alg;
    }
  }
  return -7;
}

/**
 * Create a FIDO2 credential using a hardware security key.
 */
async function createCredential(options) {
  const device = await resolveDevice();
  const { clientDataJSON, clientDataHash } = prepareClientData("webauthn.create", options.challenge, options.origin);

  // We use standard base64 for hashes and credential IDs.
  const inputLines = [
    clientDataHash.toString("base64"),
    sanitizeForFido2(options.rpId),
    sanitizeForFido2(options.userName),
    base64urlDecode(options.userId).toString("base64"),
  ];

  const args = ["-M"];
  if (options.authenticatorSelection?.residentKey === "required") {
    args.push("-r");
  }

  const chosenAlg = selectAlgorithm(options.pubKeyCredParams, args);

  const needsPin = options.authenticatorSelection?.userVerification === "required";
  if (needsPin) {
    args.push("-v");
  }

  let pin = null;
  if (needsPin && options.pinCallback) {
    try {
      pin = await options.pinCallback();
    } catch (err) {
      throw new Error("NotAllowedError: PIN entry cancelled by user");
    }
  }

  const timeoutMs = (options.timeout || 60) * 1000;
  const { stdout } = await spawnFido2("fido2-cred", args, device, inputLines, [], timeoutMs, pin);

  const lines = stdout.trim().split("\n");
  // fido2-cred v1.16.0+ echoes back the first two input lines
  const echoOffset = lines.length > 2 && lines[1] === sanitizeForFido2(options.rpId) ? 2 : 0;
  const dataLines = lines.slice(echoOffset);

  if (dataLines.length < 4) {
    throw new Error("NotAllowedError: Unexpected fido2-cred output format");
  }

  const fmt = dataLines[0].trim();
  const authData = Buffer.from(dataLines[1], "base64");
  const credId = Buffer.from(dataLines[2], "base64");
  const signature = Buffer.from(dataLines[3], "base64");
  const x5c = dataLines.length >= 5 ? Buffer.from(dataLines[4], "base64") : null;

  const attStmt = fmt === "none"
    ? {}
    : {
      ...(fmt === "packed" ? { alg: chosenAlg } : {}),
      ...(x5c ? { x5c: [x5c] } : {}),
      sig: signature,
    };
  const attestationObject = cborEncode({ fmt, attStmt, authData });

  return {
    credentialId: base64urlEncode(credId),
    rawId: base64urlEncode(credId),
    attestationObject: base64urlEncode(attestationObject),
    clientDataJson: base64urlEncode(clientDataJSON),
    authenticatorData: base64urlEncode(authData),
    type: "public-key",
    transports: ["usb"],
    publicKeyAlgorithm: chosenAlg,
  };
}

/**
 * Get an assertion from a hardware security key.
 */
async function getAssertion(options) {
  const device = await resolveDevice();
  const { clientDataJSON, clientDataHash } = prepareClientData("webauthn.get", options.challenge, options.origin);

  const headerLines = [clientDataHash.toString("base64"), sanitizeForFido2(options.rpId)];
  const credIds = [];
  if (options.allowCredentials && options.allowCredentials.length > 0) {
    for (const cred of options.allowCredentials) {
      credIds.push(base64urlDecode(cred.id).toString("base64"));
    }
  }

  // -r enables resident/discoverable credential mode
  const args = ["-G", "-r"];
  const needsPin = options.userVerification === "required" || options.userVerification === "preferred";
  if (needsPin) {
    args.push("-v");
  }

  if (needsPin && options.pinCallback) {
    try {
      pin = await options.pinCallback();
      if (!pin || pin.trim().length === 0) {
        throw new Error("Empty PIN submitted");
      }
    } catch (err) {
      throw new Error(`NotAllowedError: PIN entry failed or cancelled: ${err.message}`);
    }
  }

  const timeoutMs = (options.timeout || 60) * 1000;
  const { stdout } = await spawnFido2("fido2-assert", args, device, headerLines, credIds, timeoutMs, pin);

  const lines = stdout.trim().split("\n");
  const echoOffset = lines.length > 2 && lines[1] === sanitizeForFido2(options.rpId) ? 2 : 0;
  const dataLines = lines.slice(echoOffset);

  if (dataLines.length < 2) {
    throw new Error("NotAllowedError: Unexpected fido2-assert output format");
  }

  const authData = Buffer.from(dataLines[0], "base64");
  const signature = Buffer.from(dataLines[1], "base64");
  let credentialId;
  if (dataLines.length >= 3) {
    credentialId = base64urlEncode(Buffer.from(dataLines[2], "base64"));
  } else if (options.allowCredentials && options.allowCredentials.length === 1) {
    credentialId = options.allowCredentials[0].id;
  } else {
    throw new Error("NotAllowedError: fido2-assert did not return a credential ID");
  }
  const userHandle = dataLines.length >= 4 ? base64urlEncode(Buffer.from(dataLines[3], "base64")) : null;

  return {
    credentialId,
    rawId: credentialId,
    authenticatorData: base64urlEncode(authData),
    clientDataJson: base64urlEncode(clientDataJSON),
    signature: base64urlEncode(signature),
    userHandle,
    type: "public-key",
  };
}

module.exports = { isAvailable, discoverDevices, createCredential, getAssertion };
