/**
 * NE200 Working Example
 *
 * Complete working flow for TP-Link NE200 5G Router:
 *
 * Key differences from other TP-Link routers:
 * 1. Endpoint: /cgi_gdpr?9 (with ?9 query parameter)
 * 2. JSON payload format (not text-based)
 * 3. Username is "user" (not "admin")
 * 4. Login: 256-char signature (with key/iv)
 * 5. Data requests: 128-char signature (without key/iv) + Cookie + TokenID
 * 6. Operations: "go" (get one), "gl" (get list), "cgi" (login/etc)
 * 7. OIDs: DEV2_* prefix (not IGD_*)
 */

const ROUTER_URL = Deno.args[0] ?? "http://192.168.254.1";
const PASSWORD = Deno.args[1] ?? "hunter2";
const POLL_INTERVAL_MS = 30_000; // 30 seconds

const baseUrl = ROUTER_URL.startsWith("http") ? ROUTER_URL : `http://${ROUTER_URL}`;

console.log("=".repeat(60));
console.log("NE200 5G Signal Monitor");
console.log("=".repeat(60));
console.log(`Router: ${baseUrl}`);

import { fetchPublicKey } from "../client/fetchPublicKey.ts";
import { createEncryption } from "../client/encryption.ts";

// Helper to decrypt chunked HTTP/0.9 response
function parseAndDecrypt(stdout: string, encryption: ReturnType<typeof createEncryption>): string | null {
  const lines = stdout.split(/\r?\n/).filter(l => l.length > 0);
  let respData = "";
  for (const line of lines) {
    // Skip chunk size indicators (hex numbers)
    if (!/^[0-9a-fA-F]+$/.test(line)) respData += line;
  }

  if (respData && !respData.includes("<html>")) {
    try {
      return encryption.decrypt(respData);
    } catch (e) {
      return `[Decrypt error: ${e}]`;
    }
  }
  return respData || null;
}

// Helper to make curl request (since Deno fetch doesn't support HTTP/0.9)
async function curlRequest(
  url: string,
  body: string,
  headers: Record<string, string>
): Promise<string> {
  const args = ["-s", "-m", "10", "--http0.9", "-X", "POST", url, "-d", body];
  for (const [k, v] of Object.entries(headers)) {
    args.push("-H", `${k}: ${v}`);
  }
  const result = await new Deno.Command("curl", {
    args,
    stdout: "piped",
    stderr: "piped",
  }).output();
  return new TextDecoder().decode(result.stdout);
}

// Step 1: Get RSA public key
console.log("\n[1] Fetching RSA public key...");
const keyInfo = await fetchPublicKey(baseUrl);
console.log(`    Sequence: ${keyInfo.sequence}`);

// Create encryption with "user" username (NE200 specific)
const encryption = createEncryption({
  modulus: keyInfo.modulus,
  exponent: keyInfo.exponent,
  username: "user",  // NE200 uses "user" not "admin"
  password: PASSWORD,
});

const key = new TextDecoder().decode(encryption.key);
const iv = new TextDecoder().decode(encryption.iv);

// Step 2: Login with 256-char signature (with key/iv)
console.log("\n[2] Logging in...");
const loginPayload = JSON.stringify({
  data: {
    UserName: btoa("user"),
    Passwd: btoa(PASSWORD),
    Action: "1",
    stack: "0,0,0,0,0,0",
    pstack: "0,0,0,0,0,0",
  },
  operation: "cgi",
  oid: "/cgi/login",
});

// Include key/iv for 256-char signature (required for login)
const { data: loginData, sign: loginSign } = encryption.encrypt(
  new TextEncoder().encode(loginPayload),
  keyInfo.sequence,
  { key, iv },
);

const loginBody = `sign=${loginSign}\r\ndata=${loginData}\r\n`;

// Login with verbose to get Set-Cookie header
const loginCmd = new Deno.Command("curl", {
  args: [
    "-v", "-m", "10", "--http0.9", "-X", "POST",
    `${baseUrl}/cgi_gdpr?9`,
    "-H", "Accept: text/plain, */*; q=0.01",
    "-H", "Content-Type: text/plain",
    "-H", `Origin: ${baseUrl}`,
    "-H", `Referer: ${baseUrl}/`,
    "-H", "X-Requested-With: XMLHttpRequest",
    "-d", loginBody,
  ],
  stdout: "piped",
  stderr: "piped",
});

const loginResult = await loginCmd.output();
const loginStderr = new TextDecoder().decode(loginResult.stderr);
const loginStdout = new TextDecoder().decode(loginResult.stdout);
const loginResponse = parseAndDecrypt(loginStdout, encryption);

if (!loginResponse?.includes("$.ret=0")) {
  console.error(`    Login failed: ${loginResponse}`);
  Deno.exit(1);
}
console.log(`    Login: ${loginResponse}`);

// Extract session cookie
const cookieMatch = loginStderr.match(/set-cookie:\s*JSESSIONID=([^;\s]+)/i);
const sessionId = cookieMatch?.[1] ?? "";
if (!sessionId) {
  console.error("    Failed to get session cookie");
  Deno.exit(1);
}
console.log(`    Session: ${sessionId}`);

// Step 3: Fetch token from main page
console.log("\n[3] Fetching token...");
const tokenResult = await new Deno.Command("curl", {
  args: ["-s", "-m", "10", `${baseUrl}/`, "-H", `Cookie: JSESSIONID=${sessionId}`],
  stdout: "piped",
}).output();
const tokenHtml = new TextDecoder().decode(tokenResult.stdout);
const tokenMatch = tokenHtml.match(/var token="([^"]*)"/);
const token = tokenMatch?.[1] ?? "";
if (!token) {
  console.error("    Failed to get token");
  Deno.exit(1);
}
console.log(`    Token: ${token}`);

// Common headers for data requests
const dataHeaders = {
  "Accept": "text/plain, */*; q=0.01",
  "Content-Type": "text/plain",
  "Origin": baseUrl,
  "Referer": `${baseUrl}/`,
  "Cookie": `JSESSIONID=${sessionId}`,
  "TokenID": token,
  "X-Requested-With": "XMLHttpRequest",
};

// Helper to fetch an OID
async function fetchOid(oid: string, operation: "go" | "gl" = "go", extraData: Record<string, string> = {}): Promise<Record<string, unknown> | null> {
  const payload = JSON.stringify({
    data: {
      ...extraData,
      stack: operation === "gl" ? "0,0,0,0,0,0" : "1,0,0,0,0,0",
      pstack: "0,0,0,0,0,0"
    },
    operation,
    oid
  });

  const { data, sign } = encryption.encrypt(
    new TextEncoder().encode(payload),
    keyInfo.sequence,
  );

  const response = await curlRequest(
    `${baseUrl}/cgi_gdpr?9`,
    `sign=${sign}\r\ndata=${data}\r\n`,
    dataHeaders
  );

  const decrypted = parseAndDecrypt(response, encryption);
  if (decrypted) {
    try {
      return JSON.parse(decrypted);
    } catch {
      return null;
    }
  }
  return null;
}

// Format signal bar display
function signalBars(strength: number, max: number = 4): string {
  const filled = "█".repeat(strength);
  const empty = "░".repeat(max - strength);
  return `[${filled}${empty}]`;
}

// Format uptime
function formatUptime(seconds: number): string {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${mins}m`;
}

// Network type mapping
const networkTypes: Record<string, string> = {
  "-1": "No Service",
  "0": "No Service",
  "1": "2G GSM",
  "2": "3G WCDMA",
  "3": "4G LTE",
  "8": "5G NSA",
  "9": "5G SA",
};

// Fetch and display signal info
async function displaySignalInfo(): Promise<void> {
  const timestamp = new Date().toLocaleTimeString();
  console.log(`\n${"─".repeat(60)}`);
  console.log(`Signal Report - ${timestamp}`);
  console.log(`${"─".repeat(60)}`);

  // Fetch LTE link config (basic signal info)
  const lte = await fetchOid("DEV2_LTE_LINK_CFG");
  if (lte?.success) {
    const d = lte.data as Record<string, unknown>;
    const networkType = networkTypes[String(d.networkType)] ?? `Unknown (${d.networkType})`;
    const signalStrength = Number(d.signalStrength) || 0;

    console.log(`\n  Network:     ${networkType}`);
    console.log(`  Signal:      ${signalBars(signalStrength)} ${signalStrength}/4`);
    console.log(`  Band:        ${d.connectedBand || "N/A"}`);
    console.log(`  IPv4:        ${d.ipv4 || "N/A"}`);
    if (d.ipv6) console.log(`  IPv6:        ${d.ipv6}`);
  }

  // Fetch detailed serving cell info (this is where the good data is!)
  const cells = await fetchOid("DEV2_LTE_SERVING_CELL_INFO", "gl");
  if (cells?.success && Array.isArray(cells.data)) {
    const activeCells = (cells.data as Record<string, unknown>[]).filter(
      c => c.cellConnectionStatus === "1"
    );

    for (const cell of activeCells) {
      const netType = networkTypes[String(cell.networkType)] ?? `Type ${cell.networkType}`;
      const isNR = cell.networkType === "8" || cell.networkType === "9";

      console.log(`\n  --- ${netType} Cell (Band ${cell.band}) ---`);
      console.log(`  Signal:      ${signalBars(Number(cell.signalStrength))} ${cell.signalStrength}/4`);
      console.log(`  Cell ID:     ${cell.cid || "N/A"}`);
      console.log(`  PCI:         ${cell.PCI || "N/A"}`);
      console.log(`  TAC:         ${cell.TAC || "N/A"}`);
      console.log(`  ARFCN:       ${cell.ARFCN || "N/A"}`);

      if (isNR) {
        // 5G NR uses SS-RSRP/SS-RSRQ/SS-SINR
        if (cell.SSRSRP && cell.SSRSRP !== "0") console.log(`  SS-RSRP:     ${cell.SSRSRP} dBm`);
        if (cell.SSRSRQ && cell.SSRSRQ !== "0") console.log(`  SS-RSRQ:     ${cell.SSRSRQ} dB`);
        if (cell.SSSINR && cell.SSSINR !== "0") console.log(`  SS-SINR:     ${Number(cell.SSSINR) / 10} dB`);
      } else {
        // 4G LTE uses RSRP/RSRQ/SNR/RSSI
        if (cell.RSRP && cell.RSRP !== "0") console.log(`  RSRP:        ${cell.RSRP} dBm`);
        if (cell.RSRQ && cell.RSRQ !== "0") console.log(`  RSRQ:        ${cell.RSRQ} dB`);
        if (cell.SNR && cell.SNR !== "0") console.log(`  SNR:         ${cell.SNR} dB`);
        if (cell.RSSI && cell.RSSI !== "0") console.log(`  RSSI:        ${cell.RSSI} dBm`);
      }

      console.log(`  Bandwidth:   ↓${Number(cell.downBandWidth) / 1000}MHz / ↑${Number(cell.upBandWidth) / 1000}MHz`);
      console.log(`  Frequency:   ↓${cell.downFreq}MHz / ↑${cell.upFreq}MHz`);
      if (cell.CQI && cell.CQI !== "0") console.log(`  CQI:         ${cell.CQI}`);
      if (cell.downlinkModType) console.log(`  Modulation:  ↓${cell.downlinkModType} / ↑${cell.uplinkModType}`);
    }
  }

  // Fetch SIM info
  const sim = await fetchOid("DEV2_CELL_INTF_USIM");
  if (sim?.success) {
    const d = sim.data as Record<string, unknown>;
    console.log(`\n  --- SIM Info ---`);
    console.log(`  Status:      ${d.status || "N/A"}`);
    if (d.ICCID) console.log(`  ICCID:       ${d.ICCID}`);
    if (d.IMSI) console.log(`  IMSI:        ${d.IMSI}`);
    if (d.MSISDN) console.log(`  MSISDN:      ${d.MSISDN}`);
  }

  // Fetch carrier info
  const prof = await fetchOid("DEV2_LTE_PROF_STAT");
  if (prof?.success) {
    const d = prof.data as Record<string, unknown>;
    console.log(`\n  --- Carrier Info ---`);
    if (d.spn) console.log(`  Carrier:     ${d.spn}`);
    if (d.ispName) console.log(`  APN:         ${d.ispName}`);
    if (d.ispMcc && d.ispMnc) console.log(`  MCC/MNC:     ${d.ispMcc}/${d.ispMnc}`);
  }

  // Fetch device info
  const dev = await fetchOid("DEV2_DEV_INFO", "go", { upTime: "" });
  if (dev?.success) {
    const d = dev.data as Record<string, unknown>;
    console.log(`\n  --- Device Info ---`);
    if (d.modelName) console.log(`  Model:       ${d.modelName}`);
    if (d.softwareVersion) console.log(`  Firmware:    ${d.softwareVersion}`);
    if (d.upTime) console.log(`  Uptime:      ${formatUptime(Number(d.upTime))}`);
  }

  // Fetch system stats
  const mem = await fetchOid("DEV2_MEM_STATUS", "go", { total: "", free: "" });
  const cpu = await fetchOid("DEV2_PROC_STATUS", "go", { CPUUsage: "" });
  if (mem?.success || cpu?.success) {
    console.log(`\n  --- System Stats ---`);
    if (cpu?.success) {
      const c = cpu.data as Record<string, unknown>;
      if (c.CPUUsage) console.log(`  CPU:         ${c.CPUUsage}%`);
    }
    if (mem?.success) {
      const m = mem.data as Record<string, unknown>;
      if (m.total && m.free) {
        const total = Number(m.total);
        const free = Number(m.free);
        const used = total - free;
        const pct = Math.round((used / total) * 100);
        console.log(`  Memory:      ${pct}% (${Math.round(used / 1024)}MB / ${Math.round(total / 1024)}MB)`);
      }
    }
  }
}

// Initial display
console.log("\n[4] Starting signal monitor...");
await displaySignalInfo();

// Continuous polling
console.log(`\n(Refreshing every ${POLL_INTERVAL_MS / 1000} seconds. Press Ctrl+C to stop)`);

setInterval(async () => {
  try {
    await displaySignalInfo();
  } catch (e) {
    console.error(`\nError fetching signal info: ${e}`);
  }
}, POLL_INTERVAL_MS);

// Keep the process running
await new Promise(() => {});
