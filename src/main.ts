import {
  DEFAULT_CONFIG,
  configSummary,
  configToQuery,
  normalizeConfig,
  type TotpConfig
} from "./shared/config";
import {
  TotpInputError,
  createOtpAuthUri,
  generateToken,
  normalizeSecret,
  remainingSeconds,
  timeCounter,
  validateSecret
} from "./shared/totp";
import { copyText, formatToken, requireElement, showToast } from "./shared/ui";

interface SavedSecret {
  id: string;
  secret: string;
  config: TotpConfig;
  updatedAt: number;
}

const STORAGE_KEY = "twofa-tool.saved-secrets.v1";
const DEMO_SECRET = "JBSWY3DPEHPK3PXP";

const secretInput = requireElement<HTMLInputElement>("#secretInput");
const clearSecretButton = requireElement<HTMLButtonElement>("#clearSecret");
const generateCodeButton = requireElement<HTMLButtonElement>("#generateCode");
const generateQrButton = requireElement<HTMLButtonElement>("#generateQr");
const saveSecretButton = requireElement<HTMLButtonElement>("#saveSecret");
const algorithmInput = requireElement<HTMLSelectElement>("#algorithmInput");
const digitsInput = requireElement<HTMLSelectElement>("#digitsInput");
const periodInput = requireElement<HTMLInputElement>("#periodInput");
const issuerInput = requireElement<HTMLInputElement>("#issuerInput");
const labelInput = requireElement<HTMLInputElement>("#labelInput");
const advancedSummary = requireElement<HTMLElement>("#advancedSummary");
const statusLine = requireElement<HTMLElement>("#statusLine");
const tokenPanel = requireElement<HTMLElement>("#tokenPanel");
const tokenValue = requireElement<HTMLButtonElement>("#tokenValue");
const timerPanel = requireElement<HTMLElement>("#timerPanel");
const remainingSecondsEl = requireElement<HTMLElement>("#remainingSeconds");
const qrPanel = requireElement<HTMLElement>("#qrPanel");
const qrMount = requireElement<HTMLElement>("#qrMount");
const qrCanvas = createQrCanvas(qrMount);
const closeQrButton = requireElement<HTMLButtonElement>("#closeQr");
const savedList = requireElement<HTMLElement>("#savedList");
const clearSavedButton = requireElement<HTMLButtonElement>("#clearSaved");
const useDemoButton = requireElement<HTMLButtonElement>("#useDemo");
const saveDialog = requireElement<HTMLDialogElement>("#saveDialog");
const saveForm = requireElement<HTMLFormElement>("#saveForm");
const saveLabelInput = requireElement<HTMLInputElement>("#saveLabelInput");
const cancelSaveButton = requireElement<HTMLButtonElement>("#cancelSave");

let activeSecret = "";
let activeConfig = DEFAULT_CONFIG;
let activeToken = "";
let activeCounter = -1;
let ticker = 0;
let codeAutoRefreshEnabled = false;
let qrAutoRefreshEnabled = false;
let refreshTimer = 0;
let qrRenderVersion = 0;
let generationVersion = 0;
let qrCodeModulePromise: Promise<typeof import("qrcode")> | null = null;

async function loadQrCodeModule(): Promise<typeof import("qrcode")> {
  qrCodeModulePromise ??= import("qrcode");
  return qrCodeModulePromise;
}

function createQrCanvas(mount: HTMLElement): HTMLCanvasElement {
  const root = mount.attachShadow({ mode: "closed" });
  const style = document.createElement("style");
  const canvas = document.createElement("canvas");

  style.textContent = `
    :host {
      display: block;
    }

    canvas {
      display: block;
      width: 210px;
      height: 210px;
      border-radius: 12px;
      background: #fff;
      box-shadow: 0 2px 12px rgba(12, 28, 48, 0.1);
    }
  `;
  canvas.width = 210;
  canvas.height = 210;
  canvas.setAttribute("aria-hidden", "true");
  canvas.setAttribute("data-1p-ignore", "");
  canvas.setAttribute("data-op-ignore", "");
  canvas.setAttribute("data-lpignore", "true");
  canvas.setAttribute("data-bwignore", "true");
  root.append(style, canvas);

  return canvas;
}

function readConfigFromForm(): TotpConfig {
  return normalizeConfig({
    algorithm: algorithmInput.value,
    digits: digitsInput.value,
    period: periodInput.value,
    issuer: issuerInput.value,
    label: labelInput.value
  });
}

function setConfigForm(config: TotpConfig): void {
  const normalized = normalizeConfig(config);
  algorithmInput.value = normalized.algorithm;
  digitsInput.value = String(normalized.digits);
  periodInput.value = String(normalized.period);
  issuerInput.value = normalized.issuer;
  labelInput.value = normalized.label;
  advancedSummary.textContent = configSummary(normalized);
}

function setStatus(message: string, kind: "error" | "ok" = "ok"): void {
  statusLine.textContent = message;
  statusLine.dataset.kind = kind;
  statusLine.hidden = false;
}

function clearStatus(): void {
  statusLine.textContent = "";
  statusLine.hidden = true;
}

function getSavedSecrets(): SavedSecret[] {
  const raw = localStorage.getItem(STORAGE_KEY);
  if (!raw) {
    return [];
  }

  try {
    const parsed = JSON.parse(raw) as SavedSecret[];
    if (!Array.isArray(parsed)) {
      return [];
    }

    return parsed
      .filter((item) => typeof item?.secret === "string")
      .map((item) => ({
        id: typeof item.id === "string" ? item.id : createSavedId(item.secret),
        secret: normalizeSecret(item.secret),
        config: normalizeConfig(item.config),
        updatedAt: Number(item.updatedAt) || Date.now()
      }));
  } catch {
    return [];
  }
}

function setSavedSecrets(items: SavedSecret[]): void {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(items));
}

function createSavedId(secret: string): string {
  const suffix =
    typeof globalThis.crypto?.randomUUID === "function"
      ? globalThis.crypto.randomUUID()
      : `${Date.now()}-${Math.round(Math.random() * 100000)}`;
  return `${normalizeSecret(secret)}-${suffix}`;
}

function maskSecret(secret: string): string {
  const normalized = normalizeSecret(secret);
  if (normalized.length <= 10) {
    return normalized;
  }
  return `${normalized.slice(0, 6)}...${normalized.slice(-4)}`;
}

function buildTwoFaPath(secret: string, config: TotpConfig): string {
  return `/2fa/${encodeURIComponent(normalizeSecret(secret))}${configToQuery(config)}`;
}

function renderSavedSecrets(): void {
  const items = getSavedSecrets();
  savedList.replaceChildren();

  if (!items.length) {
    const empty = document.createElement("p");
    empty.className = "empty-state";
    empty.textContent = "暂无保存的密钥";
    savedList.append(empty);
    return;
  }

  for (const item of items) {
    const row = document.createElement("article");
    row.className = "saved-item";

    const displayLabel = item.config.label.trim();
    const useButton = document.createElement("button");
    useButton.type = "button";
    useButton.className = "saved-use";
    useButton.dataset.hasLabel = displayLabel ? "true" : "false";

    const title = document.createElement("strong");
    title.textContent = displayLabel || maskSecret(item.secret);

    const meta = document.createElement("span");
    meta.textContent = displayLabel
      ? `${maskSecret(item.secret)} · ${configSummary(item.config)}`
      : configSummary(item.config);

    useButton.append(title, meta);
    useButton.addEventListener("click", () => {
      secretInput.value = item.secret;
      setConfigForm(item.config);
      void generateAndRefreshQrIfNeeded();
    });

    const openLink = document.createElement("a");
    openLink.className = "saved-open";
    openLink.href = buildTwoFaPath(item.secret, item.config);
    openLink.target = "_blank";
    openLink.rel = "noreferrer";
    openLink.textContent = "打开";

    const deleteButton = document.createElement("button");
    deleteButton.type = "button";
    deleteButton.className = "saved-delete";
    deleteButton.textContent = "删除";
    deleteButton.addEventListener("click", () => {
      setSavedSecrets(getSavedSecrets().filter((saved) => saved.id !== item.id));
      renderSavedSecrets();
      showToast("已删除保存项");
    });

    row.append(useButton, openLink, deleteButton);
    savedList.append(row);
  }
}

function updateTimer(): void {
  if (!activeSecret) {
    return;
  }

  const secret = activeSecret;
  const config = activeConfig;
  const timestamp = Date.now();
  const counter = timeCounter(config, timestamp);
  remainingSecondsEl.textContent = String(remainingSeconds(config, timestamp));

  if (counter === activeCounter && activeToken) {
    return;
  }

  void generateToken(secret, config, timestamp)
    .then((nextToken) => {
      if (
        secret !== activeSecret ||
        config !== activeConfig ||
        counter !== timeCounter(config)
      ) {
        return;
      }

      activeCounter = counter;
      if (nextToken !== activeToken) {
        activeToken = nextToken;
        tokenValue.textContent = formatToken(nextToken);
      }
    })
    .catch((error) => {
      if (secret !== activeSecret || config !== activeConfig) {
        return;
      }

      stopTicker();
      showError(error);
    });
}

function startTicker(): void {
  stopTicker();
  updateTimer();
  ticker = window.setInterval(updateTimer, 500);
}

function stopTicker(): void {
  if (ticker) {
    window.clearInterval(ticker);
    ticker = 0;
  }
}

function showError(error: unknown): void {
  const message =
    error instanceof TotpInputError
      ? error.message
      : "生成失败，请检查密钥和高级设置";
  setStatus(message, "error");
}

async function copyActiveToken(): Promise<void> {
  if (!activeToken) {
    return;
  }

  const copied = await copyText(activeToken);
  showToast(copied ? "验证码已复制" : "复制失败，请手动复制");
}

async function generateCurrentCode(): Promise<boolean> {
  clearStatus();
  const version = ++generationVersion;

  try {
    const config = readConfigFromForm();
    const secret = validateSecret(secretInput.value);
    const timestamp = Date.now();
    const token = await generateToken(secret, config, timestamp);

    if (version !== generationVersion) {
      return false;
    }

    activeSecret = secret;
    activeConfig = config;
    activeToken = token;
    activeCounter = timeCounter(config, timestamp);
    tokenValue.textContent = formatToken(token);
    tokenPanel.hidden = false;
    timerPanel.hidden = false;
    startTicker();

    return true;
  } catch (error) {
    if (version !== generationVersion) {
      return false;
    }

    activeSecret = "";
    activeToken = "";
    activeCounter = -1;
    tokenPanel.hidden = true;
    timerPanel.hidden = true;
    qrPanel.hidden = true;
    stopTicker();
    showError(error);
    return false;
  }
}

async function drawQrCode(showStatus = true): Promise<void> {
  if (!activeSecret) {
    return;
  }

  const renderVersion = ++qrRenderVersion;
  const uri = createOtpAuthUri(activeSecret, activeConfig);
  const QRCode = await loadQrCodeModule();

  if (renderVersion !== qrRenderVersion) {
    return;
  }

  const nextCanvas = document.createElement("canvas");
  await QRCode.toCanvas(nextCanvas, uri, {
    margin: 1,
    width: 210,
    color: {
      dark: "#1d2b3a",
      light: "#ffffff"
    }
  });

  if (renderVersion !== qrRenderVersion) {
    return;
  }

  qrCanvas.width = nextCanvas.width;
  qrCanvas.height = nextCanvas.height;
  qrCanvas.getContext("2d")?.drawImage(nextCanvas, 0, 0);
  qrPanel.hidden = false;
  if (showStatus) {
    setStatus("二维码已生成", "ok");
  }
}

async function renderQrCode(): Promise<void> {
  codeAutoRefreshEnabled = true;
  qrAutoRefreshEnabled = true;

  const ok = await generateCurrentCode();
  if (ok) {
    await drawQrCode();
  }
}

async function refreshGeneratedOutput(): Promise<void> {
  if (!codeAutoRefreshEnabled && !qrAutoRefreshEnabled) {
    return;
  }

  const ok = await generateCurrentCode();
  if (ok && qrAutoRefreshEnabled) {
    await drawQrCode(false);
  }
}

async function generateAndRefreshQrIfNeeded(): Promise<void> {
  codeAutoRefreshEnabled = true;
  const ok = await generateCurrentCode();
  if (ok && qrAutoRefreshEnabled) {
    await drawQrCode(false);
  }
}

function scheduleGeneratedRefresh(): void {
  if (!codeAutoRefreshEnabled && !qrAutoRefreshEnabled) {
    return;
  }

  window.clearTimeout(refreshTimer);
  refreshTimer = window.setTimeout(() => {
    void refreshGeneratedOutput();
  }, 120);
}

function persistCurrentSecret(labelOverride?: string): void {
  clearStatus();

  try {
    const secret = validateSecret(secretInput.value);
    const config = normalizeConfig({
      ...readConfigFromForm(),
      label: labelOverride ?? labelInput.value
    });
    const items = getSavedSecrets();
    const existingIndex = items.findIndex((item) => item.secret === secret);
    const saved: SavedSecret = {
      id: existingIndex >= 0 ? items[existingIndex].id : createSavedId(secret),
      secret,
      config,
      updatedAt: Date.now()
    };

    if (existingIndex >= 0) {
      items[existingIndex] = saved;
    } else {
      items.unshift(saved);
    }

    setSavedSecrets(items.slice(0, 20));
    renderSavedSecrets();
    setStatus("密钥已保存到本地浏览器", "ok");
  } catch (error) {
    showError(error);
  }
}

function openSaveDialog(): void {
  clearStatus();

  let secret = "";
  try {
    secret = validateSecret(secretInput.value);
  } catch (error) {
    showError(error);
    return;
  }

  const existing = getSavedSecrets().find((item) => item.secret === secret);
  saveLabelInput.value = existing?.config.label.trim() ?? "";
  if (typeof saveDialog.showModal === "function") {
    saveDialog.showModal();
    window.setTimeout(() => saveLabelInput.focus(), 0);
  } else {
    const fallbackLabel = window.prompt(
      "填写账号名（可留空）。数据只保存在当前浏览器本地，清除后无法恢复。",
      saveLabelInput.value
    );
    if (fallbackLabel !== null) {
      persistCurrentSecret(fallbackLabel.trim());
    }
  }
}

function handleConfigChange(): void {
  const config = readConfigFromForm();
  setConfigForm(config);
  scheduleGeneratedRefresh();
}

generateCodeButton.addEventListener("click", () => {
  codeAutoRefreshEnabled = true;
  void generateCurrentCode();
});
generateQrButton.addEventListener("click", () => {
  void renderQrCode();
});
saveSecretButton.addEventListener("click", openSaveDialog);
saveForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const saveLabel = saveLabelInput.value.trim();
  labelInput.value = saveLabel;
  persistCurrentSecret(saveLabel);
  saveDialog.close();
});
cancelSaveButton.addEventListener("click", () => {
  saveDialog.close();
});
tokenValue.addEventListener("click", () => {
  void copyActiveToken();
});
secretInput.addEventListener("input", () => {
  scheduleGeneratedRefresh();
});
clearSecretButton.addEventListener("click", () => {
  secretInput.value = "";
  activeSecret = "";
  activeToken = "";
  activeCounter = -1;
  generationVersion++;
  codeAutoRefreshEnabled = false;
  qrAutoRefreshEnabled = false;
  window.clearTimeout(refreshTimer);
  qrRenderVersion++;
  tokenPanel.hidden = true;
  timerPanel.hidden = true;
  qrPanel.hidden = true;
  clearStatus();
  stopTicker();
  secretInput.focus();
});
closeQrButton.addEventListener("click", () => {
  qrAutoRefreshEnabled = false;
  qrRenderVersion++;
  qrPanel.hidden = true;
});
clearSavedButton.addEventListener("click", () => {
  setSavedSecrets([]);
  renderSavedSecrets();
  showToast("已清空保存的密钥");
});
useDemoButton.addEventListener("click", () => {
  secretInput.value = DEMO_SECRET;
  setConfigForm(DEFAULT_CONFIG);
  void generateAndRefreshQrIfNeeded();
});

for (const element of [algorithmInput, digitsInput, periodInput, issuerInput, labelInput]) {
  element.addEventListener("change", handleConfigChange);
  element.addEventListener("input", () => {
    advancedSummary.textContent = configSummary(readConfigFromForm());
  });
}

setConfigForm(DEFAULT_CONFIG);
renderSavedSecrets();
