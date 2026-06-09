import { parseConfigFromSearch } from "./shared/config";
import {
  TotpInputError,
  generateToken,
  remainingPercent,
  remainingSeconds,
  timeCounter,
  validateSecret
} from "./shared/totp";
import { copyText, formatToken, requireElement, showToast } from "./shared/ui";

const tokenBox = requireElement<HTMLButtonElement>("#singleTokenBox");
const tokenValue = requireElement<HTMLElement>("#singleTokenValue");
const timerBox = requireElement<HTMLElement>("#singleTimerBox");
const remainingEl = requireElement<HTMLElement>("#singleRemaining");
const timerFill = requireElement<HTMLElement>("#singleTimerFill");
const hint = requireElement<HTMLElement>("#singleHint");
const help = requireElement<HTMLElement>("#singleHelp");

const config = parseConfigFromSearch(new URLSearchParams(window.location.search));
let secret = "";
let token = "";
let ticker = 0;
let tokenCounter = -1;

function readSecretFromPath(): string {
  const path = window.location.pathname;
  const raw = path === "/2fa" ? "" : path.replace(/^\/2fa\/?/, "");
  return decodeURIComponent(raw.split("/")[0] ?? "");
}

async function render(): Promise<void> {
  const timestamp = Date.now();
  const counter = timeCounter(config, timestamp);
  remainingEl.textContent = String(remainingSeconds(config, timestamp));
  timerFill.style.width = `${remainingPercent(config, timestamp)}%`;

  if (counter === tokenCounter && token) {
    return;
  }

  try {
    const nextToken = await generateToken(secret, config, timestamp);
    if (counter !== timeCounter(config)) {
      return;
    }

    tokenCounter = counter;
    token = nextToken;
    tokenValue.textContent = formatToken(nextToken);
  } catch (error) {
    showInvalid(error);
  }
}

function showInvalid(error: unknown): void {
  const message =
    error instanceof TotpInputError ? error.message : "密钥无效，请检查链接";
  window.clearInterval(ticker);
  token = "";
  tokenCounter = -1;
  tokenBox.classList.add("is-invalid");
  tokenValue.textContent = "密钥无效";
  timerBox.hidden = true;
  hint.textContent = message;
}

function showUsage(): void {
  window.clearInterval(ticker);
  token = "";
  tokenCounter = -1;
  tokenBox.hidden = true;
  timerBox.hidden = true;
  hint.hidden = true;
  help.hidden = false;
}

async function copyToken(): Promise<void> {
  if (!token) {
    return;
  }

  const copied = await copyText(token);
  showToast(copied ? "验证码已复制" : "复制失败，请手动复制");
}

tokenBox.addEventListener("click", () => {
  void copyToken();
});
tokenBox.addEventListener("keydown", (event) => {
  if (event.key === "Enter" || event.key === " ") {
    event.preventDefault();
    void copyToken();
  }
});

try {
  const pathSecret = readSecretFromPath();

  if (!pathSecret) {
    showUsage();
  } else {
    secret = validateSecret(pathSecret);
    void render();
    ticker = window.setInterval(() => {
      void render();
    }, 500);
  }
} catch (error) {
  showInvalid(error);
}
