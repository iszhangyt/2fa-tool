import {
  DEFAULT_CONFIG,
  configSummary,
  configToDirectQuery,
  normalizeConfig,
  type TotpConfig
} from "./shared/config";
import {
  TotpInputError,
  createOtpAuthUri,
  normalizeSecret,
  validateSecret,
  type TotpPeriod,
  type TotpSnapshot
} from "./shared/totp";
import { copyText, formatToken, requireElement, showToast } from "./shared/ui";
import { AUTO_REFRESH_DURATION_MS } from "./shared/refresh";
import { browserServiceName } from "./shared/provider";

interface SavedSecret {
  id: string;
  secret: string;
  config: TotpConfig;
  updatedAt: number;
}

const STORAGE_KEY = "twofa-tool.saved-secrets.v1";
const DEMO_SECRET = "JBSWY3DPEHPK3PXP";
const EDGE_SERVICE_NAME = browserServiceName(import.meta.env.MODE);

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
const refreshPausedMessage = requireElement<HTMLElement>("#refreshPausedMessage");
const resumeRefreshButton = requireElement<HTMLButtonElement>("#resumeRefresh");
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
let activeCurrent: TotpPeriod | null = null;
let activeNext: TotpPeriod | null = null;
let serverTimeAnchor = 0;
let performanceAnchor = 0;
let ticker = 0;
let codeAutoRefreshEnabled = false;
let qrAutoRefreshEnabled = false;
let refreshTimer = 0;
let retryTimer = 0;
let retryIndex = 0;
let refreshRequestedForExpiry = 0;
let autoRefreshActive = false;
let autoRefreshDeadline = 0;
let pageRecoveryRequired = false;
let pageRecoveryInFlight = false;
let lastLifecycleHeartbeat = performance.now();
let qrRenderVersion = 0;
let generationVersion = 0;
let snapshotAbortController: AbortController | null = null;
let qrCodeModulePromise: Promise<typeof import("qrcode")> | null = null;

const RETRY_DELAYS = [1000, 2000, 4000, 10000];
const SUSPENSION_GAP_MS = 5_000;

class TotpServiceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TotpServiceError";
  }
}

async function loadQrCodeModule(): Promise<typeof import("qrcode")> {
  qrCodeModulePromise ??= import("qrcode").catch((error: unknown) => {
    qrCodeModulePromise = null;
    throw error;
  });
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
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return [];
    }
    const parsed = JSON.parse(raw) as SavedSecret[];
    if (!Array.isArray(parsed)) {
      return [];
    }

    return parsed
      .filter((item) => typeof item?.secret === "string")
      .map((item) => ({
        id:
          typeof item.id === "string" && item.id
            ? item.id
            : `legacy-${normalizeSecret(item.secret)}`,
        secret: normalizeSecret(item.secret),
        config: normalizeConfig(item.config),
        updatedAt: Number(item.updatedAt) || Date.now()
      }));
  } catch {
    return [];
  }
}

function setSavedSecrets(items: SavedSecret[]): boolean {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(items));
    return true;
  } catch {
    return false;
  }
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
  return `/2fa/${encodeURIComponent(normalizeSecret(secret))}${configToDirectQuery(config)}`;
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
      if (!setSavedSecrets(getSavedSecrets().filter((saved) => saved.id !== item.id))) {
        setStatus("当前浏览器禁止本地存储，无法删除保存项", "error");
        return;
      }
      renderSavedSecrets();
      showToast("已删除保存项");
    });

    row.append(useButton, openLink, deleteButton);
    savedList.append(row);
  }
}

function estimatedServerNow(): number {
  return serverTimeAnchor + (performance.now() - performanceAnchor);
}

function renderActivePeriod(period: TotpPeriod): void {
  activeCurrent = period;
  activeToken = period.token;
  const formatted = formatToken(period.token);
  if (tokenValue.textContent !== formatted) {
    tokenValue.textContent = formatted;
  }
}

function setRefreshPausedControls(paused: boolean): void {
  refreshPausedMessage.hidden = !paused;
  resumeRefreshButton.hidden = !paused;
  resumeRefreshButton.disabled = false;
}

function beginAutoRefreshSession(): void {
  autoRefreshActive = true;
  autoRefreshDeadline = estimatedServerNow() + AUTO_REFRESH_DURATION_MS;
  pageRecoveryRequired = false;
  lastLifecycleHeartbeat = performance.now();
  setRefreshPausedControls(false);
}

function clearAutoRefreshSession(): void {
  autoRefreshActive = false;
  autoRefreshDeadline = 0;
  setRefreshPausedControls(false);
  window.clearTimeout(retryTimer);
  retryTimer = 0;
  retryIndex = 0;
  refreshRequestedForExpiry = 0;
  pageRecoveryRequired = false;
  pageRecoveryInFlight = false;
  lastLifecycleHeartbeat = performance.now();
}

function pauseAutoRefreshSession(): void {
  if (!autoRefreshActive) {
    return;
  }

  autoRefreshActive = false;
  autoRefreshDeadline = 0;
  window.clearTimeout(retryTimer);
  retryTimer = 0;
  retryIndex = 0;
  refreshRequestedForExpiry = 0;
  snapshotAbortController?.abort();
  snapshotAbortController = null;
  generationVersion++;
  setRefreshPausedControls(true);
}

function requestRefreshOncePerPeriod(): void {
  if (
    !autoRefreshActive ||
    !activeCurrent ||
    refreshRequestedForExpiry === activeCurrent.expiresAt
  ) {
    return;
  }
  refreshRequestedForExpiry = activeCurrent.expiresAt;
  void refreshActiveSnapshot();
}

function recordLifecycleHeartbeat(): void {
  const now = performance.now();
  if (now - lastLifecycleHeartbeat >= SUSPENSION_GAP_MS) {
    pageRecoveryRequired = true;
  }
  lastLifecycleHeartbeat = now;
}

function updateTimer(): void {
  recordLifecycleHeartbeat();
  if (!activeSecret || !activeCurrent) {
    return;
  }

  if (!document.hidden && pageRecoveryRequired) {
    void recoverAfterPageFreeze();
    return;
  }
  if (pageRecoveryInFlight) {
    return;
  }

  const now = estimatedServerNow();
  if (autoRefreshActive && now >= autoRefreshDeadline) {
    pauseAutoRefreshSession();
  }

  if (now >= activeCurrent.expiresAt) {
    if (autoRefreshActive && activeNext && now < activeNext.expiresAt) {
      const prepared = activeNext;
      activeNext = null;
      renderActivePeriod(prepared);
      requestRefreshOncePerPeriod();
    } else if (autoRefreshActive) {
      if (activeToken) {
        activeToken = "";
        tokenValue.textContent = "------";
        setStatus("验证码已过期，正在重新连接服务端", "error");
      }
      requestRefreshOncePerPeriod();
    } else {
      activeToken = "";
      tokenValue.textContent = "------";
      remainingSecondsEl.textContent = "0";
      stopTicker();
      return;
    }
  }

  const remaining = Math.max(
    0,
    Math.ceil((activeCurrent.expiresAt - estimatedServerNow()) / 1000)
  );
  remainingSecondsEl.textContent = String(remaining);
}

function startTicker(): void {
  stopTicker();
  updateTimer();
  ticker = window.setInterval(updateTimer, 250);
}

function stopTicker(): void {
  if (ticker) {
    window.clearInterval(ticker);
    ticker = 0;
  }
}

function showError(error: unknown): void {
  const message =
    error instanceof TotpInputError || error instanceof TotpServiceError
      ? error.message
      : "服务暂时不可用，请检查网络后重试";
  setStatus(message, "error");
}

async function copyActiveToken(): Promise<void> {
  if (!activeToken) {
    return;
  }

  const copied = await copyText(activeToken);
  showToast(copied ? "验证码已复制" : "复制失败，请手动复制");
}

function isTotpPeriod(value: unknown): value is TotpPeriod {
  if (!value || typeof value !== "object") {
    return false;
  }
  const period = value as Partial<TotpPeriod>;
  return (
    typeof period.token === "string" &&
    Number.isFinite(period.validFrom) &&
    Number.isFinite(period.expiresAt)
  );
}

function isTotpSnapshot(value: unknown): value is TotpSnapshot {
  if (!value || typeof value !== "object") {
    return false;
  }
  const snapshot = value as Partial<TotpSnapshot>;
  return (
    Number.isFinite(snapshot.serverTime) &&
    isTotpPeriod(snapshot.current) &&
    isTotpPeriod(snapshot.next)
  );
}

async function fetchTotpSnapshot(
  secret: string,
  config: TotpConfig,
  signal: AbortSignal
): Promise<{ snapshot: TotpSnapshot; requestEnded: number; halfRoundTrip: number }> {
  const requestStarted = performance.now();
  const response = await fetch("/api/totp", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    credentials: "same-origin",
    referrerPolicy: "no-referrer",
    signal,
    body: JSON.stringify({
      secret,
      algorithm: config.algorithm,
      digits: config.digits,
      period: config.period
    })
  });
  const body = (await response.json().catch(() => null)) as
    | TotpSnapshot
    | { error?: { message?: string } }
    | null;

  if (!response.ok || !isTotpSnapshot(body)) {
    const message =
      body && "error" in body && body.error?.message
        ? body.error.message
        : "验证码服务请求失败";
    throw new TotpServiceError(message);
  }

  const requestEnded = performance.now();
  return {
    snapshot: body,
    requestEnded,
    halfRoundTrip: Math.max(0, requestEnded - requestStarted) / 2
  };
}

function adoptSnapshot(
  secret: string,
  config: TotpConfig,
  snapshot: TotpSnapshot,
  requestEnded: number,
  halfRoundTrip: number,
  startNewSession: boolean
): void {
  activeSecret = secret;
  activeConfig = config;
  activeCurrent = snapshot.current;
  activeNext = snapshot.next;
  performanceAnchor = requestEnded;
  serverTimeAnchor = snapshot.serverTime + halfRoundTrip;

  const now = estimatedServerNow();
  if (now >= activeCurrent.expiresAt && now < activeNext.expiresAt) {
    activeCurrent = activeNext;
    activeNext = null;
  }

  renderActivePeriod(activeCurrent);
  tokenPanel.hidden = false;
  timerPanel.hidden = false;
  refreshRequestedForExpiry = 0;
  if (startNewSession) {
    beginAutoRefreshSession();
  }
  retryIndex = 0;
  if (retryTimer) {
    window.clearTimeout(retryTimer);
    retryTimer = 0;
  }
  if (statusLine.dataset.kind === "error") {
    clearStatus();
  }
  startTicker();
}

function scheduleServerRetry(): void {
  if (!autoRefreshActive || retryTimer || !activeSecret) {
    return;
  }
  const delay = RETRY_DELAYS[Math.min(retryIndex, RETRY_DELAYS.length - 1)];
  retryIndex += 1;
  retryTimer = window.setTimeout(() => {
    retryTimer = 0;
    void refreshActiveSnapshot();
  }, delay);
}

async function requestAndApplySnapshot(
  secret: string,
  config: TotpConfig,
  preserveExisting: boolean,
  startNewSession = false
): Promise<boolean> {
  if (
    preserveExisting &&
    (snapshotAbortController || (!autoRefreshActive && !startNewSession))
  ) {
    return false;
  }

  snapshotAbortController?.abort();
  const controller = new AbortController();
  snapshotAbortController = controller;
  const version = ++generationVersion;

  try {
    const result = await fetchTotpSnapshot(secret, config, controller.signal);

    if (version !== generationVersion) {
      return false;
    }
    if (preserveExisting && !autoRefreshActive && !startNewSession) {
      return false;
    }
    const responseServerNow = result.snapshot.serverTime + result.halfRoundTrip;
    if (
      preserveExisting &&
      !startNewSession &&
      autoRefreshActive &&
      responseServerNow >= autoRefreshDeadline
    ) {
      performanceAnchor = result.requestEnded;
      serverTimeAnchor = responseServerNow;
      pauseAutoRefreshSession();
      updateTimer();
      return false;
    }
    if (responseServerNow >= result.snapshot.next.expiresAt) {
      throw new TotpServiceError("验证码响应已过期，请重试");
    }

    adoptSnapshot(
      secret,
      config,
      result.snapshot,
      result.requestEnded,
      result.halfRoundTrip,
      startNewSession
    );
    return true;
  } catch (error) {
    if (version !== generationVersion || controller.signal.aborted) {
      return false;
    }

    showError(error);
    if (preserveExisting && activeCurrent) {
      if (autoRefreshActive) {
        scheduleServerRetry();
      }
      return false;
    }

    activeSecret = "";
    activeToken = "";
    activeCurrent = null;
    activeNext = null;
    clearAutoRefreshSession();
    tokenPanel.hidden = true;
    timerPanel.hidden = true;
    qrPanel.hidden = true;
    stopTicker();
    return false;
  } finally {
    if (snapshotAbortController === controller) {
      snapshotAbortController = null;
    }
  }
}

async function generateCurrentCode(): Promise<boolean> {
  clearStatus();
  try {
    const config = readConfigFromForm();
    const secret = validateSecret(secretInput.value);
    return requestAndApplySnapshot(secret, config, false, true);
  } catch (error) {
    showError(error);
    return false;
  }
}

async function refreshActiveSnapshot(startNewSession = false): Promise<boolean> {
  if (!activeSecret || (!autoRefreshActive && !startNewSession)) {
    return false;
  }
  return requestAndApplySnapshot(
    activeSecret,
    activeConfig,
    true,
    startNewSession
  );
}

async function recoverAfterPageFreeze(): Promise<void> {
  if (!activeSecret || pageRecoveryInFlight) {
    return;
  }

  pageRecoveryRequired = false;
  pageRecoveryInFlight = true;
  const secret = activeSecret;
  const config = activeConfig;

  snapshotAbortController?.abort();
  snapshotAbortController = null;
  generationVersion++;

  try {
    const refreshed = await requestAndApplySnapshot(secret, config, true, true);
    if (!refreshed && activeSecret === secret && !autoRefreshActive) {
      setRefreshPausedControls(true);
    }
  } finally {
    pageRecoveryInFlight = false;
    lastLifecycleHeartbeat = performance.now();
  }
}

async function drawQrCode(showStatus = true): Promise<boolean> {
  if (!activeSecret) {
    return false;
  }

  const renderVersion = ++qrRenderVersion;
  try {
    const uri = createOtpAuthUri(activeSecret, activeConfig);
    const QRCode = await loadQrCodeModule();

    if (renderVersion !== qrRenderVersion) {
      return false;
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
      return false;
    }

    qrCanvas.width = nextCanvas.width;
    qrCanvas.height = nextCanvas.height;
    const context = qrCanvas.getContext("2d");
    if (!context) {
      throw new Error("Canvas 2D is unavailable");
    }
    context.drawImage(nextCanvas, 0, 0);
    qrPanel.hidden = false;
    if (showStatus) {
      setStatus("二维码已生成", "ok");
    }
    return true;
  } catch {
    if (renderVersion !== qrRenderVersion) {
      return false;
    }
    qrPanel.hidden = true;
    setStatus("二维码生成失败，请检查网络后重试", "error");
    return false;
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

    if (!setSavedSecrets(items.slice(0, 20))) {
      throw new TotpServiceError("当前浏览器禁止本地存储，无法保存密钥");
    }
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
      `填写账号名（可留空）。保存项只写入当前浏览器；生成验证码时密钥会发送到 ${EDGE_SERVICE_NAME}。`,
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
  if (activeSecret && normalizeSecret(secretInput.value) !== activeSecret) {
    snapshotAbortController?.abort();
    snapshotAbortController = null;
    generationVersion++;
    activeSecret = "";
    activeToken = "";
    activeCurrent = null;
    activeNext = null;
    clearAutoRefreshSession();
    tokenPanel.hidden = true;
    timerPanel.hidden = true;
    qrPanel.hidden = true;
    qrRenderVersion++;
    stopTicker();
  }
  scheduleGeneratedRefresh();
});
clearSecretButton.addEventListener("click", () => {
  secretInput.value = "";
  snapshotAbortController?.abort();
  snapshotAbortController = null;
  activeSecret = "";
  activeToken = "";
  activeCurrent = null;
  activeNext = null;
  generationVersion++;
  codeAutoRefreshEnabled = false;
  qrAutoRefreshEnabled = false;
  window.clearTimeout(refreshTimer);
  clearAutoRefreshSession();
  qrRenderVersion++;
  tokenPanel.hidden = true;
  timerPanel.hidden = true;
  qrPanel.hidden = true;
  clearStatus();
  stopTicker();
  secretInput.focus();
});
resumeRefreshButton.addEventListener("click", async () => {
  if (!activeSecret) {
    return;
  }
  resumeRefreshButton.disabled = true;
  const refreshed = await refreshActiveSnapshot(true);
  if (!refreshed) {
    resumeRefreshButton.disabled = false;
    setRefreshPausedControls(true);
  }
});
document.addEventListener("visibilitychange", () => {
  recordLifecycleHeartbeat();
  if (!activeSecret) {
    return;
  }
  if (!document.hidden && pageRecoveryRequired) {
    void recoverAfterPageFreeze();
    return;
  }
  updateTimer();
  if (!document.hidden && autoRefreshActive) {
    void refreshActiveSnapshot();
  }
});
document.addEventListener("freeze", () => {
  pageRecoveryRequired = true;
});
document.addEventListener("resume", () => {
  if (!document.hidden) {
    void recoverAfterPageFreeze();
  }
});
window.addEventListener("pageshow", (event) => {
  if (event.persisted) {
    pageRecoveryRequired = true;
    void recoverAfterPageFreeze();
  }
});
closeQrButton.addEventListener("click", () => {
  qrAutoRefreshEnabled = false;
  qrRenderVersion++;
  qrPanel.hidden = true;
});
clearSavedButton.addEventListener("click", () => {
  if (!setSavedSecrets([])) {
    setStatus("当前浏览器禁止本地存储，无法清空保存项", "error");
    return;
  }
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
