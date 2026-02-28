/**
 * CAPTCHA detection and solving using 2Captcha API.
 *
 * Supports reCAPTCHA v2/v3, hCaptcha, Cloudflare Turnstile,
 * and Cloudflare Challenge pages.
 */

import type { Page } from 'playwright-core';

// --- Types ---

export type CaptchaType =
  | 'recaptcha_v2'
  | 'recaptcha_v3'
  | 'hcaptcha'
  | 'turnstile'
  | 'cloudflare_challenge';

export interface CaptchaInfo {
  type: CaptchaType;
  sitekey: string;
  pageUrl: string;
  action?: string;
  dataS?: string;
  isInvisible: boolean;
  isEnterprise: boolean;
}

export interface CaptchaSolveResult {
  type: CaptchaType;
  sitekey: string | null;
  solved: boolean;
  captchaId?: string;
  error?: string;
}

// --- Detection JS ---

const DETECTION_JS = `() => {
  const result = {
    found: false,
    type: null,
    sitekey: null,
    action: null,
    data_s: null,
    is_invisible: false,
    is_enterprise: false
  };

  // Check for Cloudflare Turnstile FIRST (before reCAPTCHA, since both use data-sitekey)
  const turnstileDiv = document.querySelector('.cf-turnstile');
  const turnstileFrame = document.querySelector('iframe[src*="challenges.cloudflare.com"]');
  if (turnstileDiv) {
    result.found = true;
    result.type = 'turnstile';
    result.sitekey = turnstileDiv.getAttribute('data-sitekey');
    if (!result.sitekey && turnstileFrame) {
      const parent = turnstileFrame.closest('[data-sitekey]');
      if (parent) result.sitekey = parent.getAttribute('data-sitekey');
      if (!result.sitekey) {
        const keyMatch = turnstileFrame.src.match(/[?&]sitekey=([^&]+)/);
        if (keyMatch) result.sitekey = keyMatch[1];
      }
    }
    return result;
  }
  if (turnstileFrame) {
    result.found = true;
    result.type = 'turnstile';
    const parent = turnstileFrame.closest('[data-sitekey]');
    if (parent) result.sitekey = parent.getAttribute('data-sitekey');
    if (!result.sitekey) {
      const keyMatch = turnstileFrame.src.match(/[?&]sitekey=([^&]+)/);
      if (keyMatch) result.sitekey = keyMatch[1];
    }
    return result;
  }

  // Check for hCaptcha
  const hcaptchaDiv = document.querySelector('.h-captcha');
  const hcaptchaFrame = document.querySelector('iframe[src*="hcaptcha"]');
  if (hcaptchaDiv) {
    result.found = true;
    result.type = 'hcaptcha';
    result.sitekey = hcaptchaDiv.getAttribute('data-sitekey');
    if (!result.sitekey && hcaptchaFrame) {
      const keyMatch = hcaptchaFrame.src.match(/sitekey=([^&]+)/);
      if (keyMatch) result.sitekey = keyMatch[1];
    }
    return result;
  }
  if (hcaptchaFrame) {
    result.found = true;
    result.type = 'hcaptcha';
    const keyMatch = hcaptchaFrame.src.match(/sitekey=([^&]+)/);
    if (keyMatch) result.sitekey = keyMatch[1];
    return result;
  }

  // Check for reCAPTCHA v2/v3
  const recaptchaDiv = document.querySelector('.g-recaptcha, [data-sitekey]');
  const recaptchaFrame = document.querySelector('iframe[src*="recaptcha"]');
  if (recaptchaDiv) {
    result.found = true;
    result.sitekey = recaptchaDiv.getAttribute('data-sitekey');
    result.data_s = recaptchaDiv.getAttribute('data-s');
    if (!result.sitekey && recaptchaFrame) {
      const keyMatch = recaptchaFrame.src.match(/[?&]k=([^&]+)/);
      if (keyMatch) result.sitekey = keyMatch[1];
    }
    const size = recaptchaDiv.getAttribute('data-size');
    result.is_invisible = size === 'invisible';
    const action = recaptchaDiv.getAttribute('data-action');
    if (action || (result.is_invisible && typeof grecaptcha !== 'undefined')) {
      result.type = 'recaptcha_v3';
      result.action = action || 'verify';
    } else {
      result.type = 'recaptcha_v2';
    }
    if (typeof grecaptcha !== 'undefined' && grecaptcha.enterprise) {
      result.is_enterprise = true;
    }
    return result;
  }
  if (recaptchaFrame) {
    result.found = true;
    const keyMatch = recaptchaFrame.src.match(/[?&]k=([^&]+)/);
    if (keyMatch) result.sitekey = keyMatch[1];
    result.type = 'recaptcha_v2';
    result.is_enterprise = recaptchaFrame.src.includes('enterprise');
    return result;
  }

  return result;
}`;

// --- Cloudflare Challenge JS ---

const IS_CHALLENGE_PAGE_JS = `() => {
  if (document.title === 'Just a moment...') return true;
  if (typeof window._cf_chl_opt !== 'undefined') return true;
  if (document.querySelector('#challenge-running, #challenge-stage')) return true;
  const text = document.body?.innerText || '';
  if (text.includes('Verify you are human') && text.includes('needs to review the security')) return true;
  return false;
}`;

const EXTRACT_SITEKEY_JS = `() => {
  if (window.__turnstileData && window.__turnstileData.sitekey) {
    return window.__turnstileData;
  }
  const scripts = document.querySelectorAll('script[src*="challenges.cloudflare.com/turnstile"]');
  for (const script of scripts) {
    const match = script.src.match(/[?&]k=([^&]+)/);
    if (match) return { sitekey: match[1] };
  }
  const widget = document.querySelector('[data-sitekey]');
  if (widget) return { sitekey: widget.getAttribute('data-sitekey') };
  const input = document.querySelector('input[name="cf-turnstile-response"]');
  if (input) {
    const parent = input.closest('[data-sitekey]');
    if (parent) return { sitekey: parent.getAttribute('data-sitekey') };
  }
  const iframe = document.querySelector('iframe[src*="challenges.cloudflare.com"]');
  if (iframe) {
    const match = iframe.src.match(/[?&]k=([^&]+)/);
    if (match) return { sitekey: match[1] };
  }
  const allScripts = document.querySelectorAll('script:not([src])');
  for (const script of allScripts) {
    const content = script.textContent || '';
    const match = content.match(/sitekey['"]\\s*:\\s*['"]([^'"]+)['"]/);
    if (match) return { sitekey: match[1] };
  }
  if (typeof window._cf_chl_opt !== 'undefined') {
    return { sitekey: '__CF_MANAGED_CHALLENGE__' };
  }
  return null;
}`;

const CALL_CALLBACK_JS = `(token) => {
  const inputs = document.querySelectorAll('input[name="cf-turnstile-response"], input[name="g-recaptcha-response"]');
  inputs.forEach(input => input.value = token);
  if (typeof window.__turnstileCallback === 'function') {
    window.__turnstileCallback(token);
    return { success: true, method: 'intercepted_callback' };
  }
  if (typeof window.turnstile !== 'undefined') {
    try {
      const widgetId = Object.keys(window.turnstile._widgets || {})[0];
      if (widgetId && window.turnstile._widgets[widgetId].callback) {
        window.turnstile._widgets[widgetId].callback(token);
        return { success: true, method: 'widget_callback' };
      }
    } catch (e) {}
  }
  if (typeof window._cf_chl_opt !== 'undefined') {
    try {
      const form = document.querySelector('form[action*="__cf_chl"]');
      if (form) { form.submit(); return { success: true, method: 'form_submit' }; }
    } catch (e) {}
  }
  const callbackAttr = document.querySelector('[data-callback]');
  if (callbackAttr) {
    const callbackName = callbackAttr.getAttribute('data-callback');
    if (typeof window[callbackName] === 'function') {
      window[callbackName](token);
      return { success: true, method: 'data_callback' };
    }
  }
  return { success: false, method: 'no_callback_found' };
}`;

// --- Token injection JS ---

const INJECT_RECAPTCHA_JS = `(token) => {
  const textarea = document.querySelector('#g-recaptcha-response, [name="g-recaptcha-response"]');
  if (textarea) textarea.value = token;
  document.querySelectorAll('iframe[src*="recaptcha"]').forEach(frame => {
    try {
      const doc = frame.contentDocument || frame.contentWindow.document;
      const inner = doc.querySelector('#g-recaptcha-response');
      if (inner) inner.value = token;
    } catch (e) {}
  });
  if (typeof ___grecaptcha_cfg !== 'undefined') {
    const clients = ___grecaptcha_cfg.clients;
    if (clients) {
      Object.keys(clients).forEach(key => {
        const client = clients[key];
        const callback = client?.H?.H?.callback || client?.R?.R?.callback || client?.callback;
        if (typeof callback === 'function') callback(token);
      });
    }
  }
  return true;
}`;

const INJECT_HCAPTCHA_JS = `(token) => {
  const textarea = document.querySelector('[name="h-captcha-response"], [name="g-recaptcha-response"]');
  if (textarea) textarea.value = token;
  return true;
}`;

const INJECT_TURNSTILE_JS = `(token) => {
  const input = document.querySelector('[name="cf-turnstile-response"]');
  if (input) input.value = token;
  document.querySelectorAll('input[type="hidden"]').forEach(el => {
    if (el.name && el.name.includes('turnstile')) el.value = token;
  });
  return true;
}`;

// --- API key retrieval ---

export function getCaptchaApiKey(): string | undefined {
  return process.env.AGENT_BROWSER_CAPTCHA_API_KEY || process.env.TWOCAPTCHA_API_KEY;
}

// --- Detection ---

interface DetectionResult {
  found: boolean;
  type: string | null;
  sitekey: string | null;
  action: string | null;
  data_s: string | null;
  is_invisible: boolean;
  is_enterprise: boolean;
}

export async function detectCaptcha(page: Page): Promise<CaptchaInfo | null> {
  let result: DetectionResult;
  try {
    result = await page.evaluate(DETECTION_JS);
  } catch {
    return null;
  }

  if (!result.found || !result.sitekey || !result.type) {
    return null;
  }

  const typeMap: Record<string, CaptchaType> = {
    recaptcha_v2: 'recaptcha_v2',
    recaptcha_v3: 'recaptcha_v3',
    hcaptcha: 'hcaptcha',
    turnstile: 'turnstile',
  };

  const captchaType = typeMap[result.type];
  if (!captchaType) return null;

  return {
    type: captchaType,
    sitekey: result.sitekey,
    pageUrl: page.url(),
    action: result.action ?? undefined,
    dataS: result.data_s ?? undefined,
    isInvisible: result.is_invisible,
    isEnterprise: result.is_enterprise,
  };
}

// --- TwoCaptchaSolver ---

const API_URL = 'https://2captcha.com';
const POLL_INTERVAL_MS = 5000;
const DEFAULT_TIMEOUT_S = 120;

export class TwoCaptchaSolver {
  private apiKey: string;
  lastCaptchaId: string | null = null;

  constructor(apiKey: string) {
    this.apiKey = apiKey;
  }

  async solve(captcha: CaptchaInfo, timeout?: number): Promise<string> {
    const params = this.buildParams(captcha);
    return this.submitAndPoll(params, timeout);
  }

  async solveCloudflareChallenge(
    sitekey: string,
    pageUrl: string,
    extraData?: Record<string, string | undefined>,
    timeout?: number
  ): Promise<string> {
    const params: Record<string, string | number> = {
      key: this.apiKey,
      method: 'turnstile',
      sitekey,
      pageurl: pageUrl,
      json: 1,
    };
    if (extraData?.action) params.action = extraData.action;
    if (extraData?.cData) params.data = extraData.cData;
    if (extraData?.chlPageData) params.pagedata = extraData.chlPageData;
    return this.submitAndPoll(params, timeout);
  }

  async reportBad(
    captchaId?: string
  ): Promise<{ reported: boolean; captchaId?: string; error?: string }> {
    const cid = captchaId ?? this.lastCaptchaId;
    if (!cid) return { reported: false, error: 'No captcha ID to report' };

    try {
      const url = `${API_URL}/res.php?key=${encodeURIComponent(this.apiKey)}&action=reportbad&id=${encodeURIComponent(cid)}&json=1`;
      const resp = await fetch(url);
      await resp.json();
      return { reported: true, captchaId: cid };
    } catch (e) {
      return { reported: false, captchaId: cid, error: String(e) };
    }
  }

  private buildParams(captcha: CaptchaInfo): Record<string, string | number> {
    const params: Record<string, string | number> = {
      key: this.apiKey,
      json: 1,
    };

    switch (captcha.type) {
      case 'recaptcha_v2':
        params.method = 'userrecaptcha';
        params.googlekey = captcha.sitekey;
        params.pageurl = captcha.pageUrl;
        if (captcha.isInvisible) params.invisible = 1;
        if (captcha.isEnterprise) params.enterprise = 1;
        if (captcha.dataS) params['data-s'] = captcha.dataS;
        break;
      case 'recaptcha_v3':
        params.method = 'userrecaptcha';
        params.googlekey = captcha.sitekey;
        params.pageurl = captcha.pageUrl;
        params.version = 'v3';
        params.action = captcha.action ?? 'verify';
        params.min_score = 0.7;
        if (captcha.isEnterprise) params.enterprise = 1;
        break;
      case 'hcaptcha':
        params.method = 'hcaptcha';
        params.sitekey = captcha.sitekey;
        params.pageurl = captcha.pageUrl;
        break;
      case 'turnstile':
        params.method = 'turnstile';
        params.sitekey = captcha.sitekey;
        params.pageurl = captcha.pageUrl;
        break;
    }

    return params;
  }

  private async submitAndPoll(
    params: Record<string, string | number>,
    timeout?: number
  ): Promise<string> {
    const maxPoll = (timeout ?? DEFAULT_TIMEOUT_S) * 1000;

    // Submit
    const formData = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      formData.append(k, String(v));
    }

    const submitResp = await fetch(`${API_URL}/in.php`, {
      method: 'POST',
      body: formData,
    });
    const submitResult = (await submitResp.json()) as { status: number; request: string };

    if (submitResult.status !== 1) {
      throw new Error(`2Captcha submit failed: ${submitResult.request}`);
    }

    const captchaId = submitResult.request;

    // Poll
    const pollUrl = `${API_URL}/res.php?key=${encodeURIComponent(this.apiKey)}&action=get&id=${encodeURIComponent(captchaId)}&json=1`;
    let elapsed = 0;

    while (elapsed < maxPoll) {
      await new Promise((r) => setTimeout(r, POLL_INTERVAL_MS));
      elapsed += POLL_INTERVAL_MS;

      const pollResp = await fetch(pollUrl);
      const pollResult = (await pollResp.json()) as { status: number; request: string };

      if (pollResult.status === 1) {
        this.lastCaptchaId = captchaId;
        return pollResult.request;
      }

      if (pollResult.request !== 'CAPCHA_NOT_READY') {
        throw new Error(`2Captcha solve failed: ${pollResult.request}`);
      }
    }

    // Timed out -- report bad for refund
    try {
      const badUrl = `${API_URL}/res.php?key=${encodeURIComponent(this.apiKey)}&action=reportbad&id=${encodeURIComponent(captchaId)}&json=1`;
      await fetch(badUrl);
    } catch {
      // ignore report error
    }
    throw new Error(`2Captcha solve timed out after ${timeout ?? DEFAULT_TIMEOUT_S}s`);
  }
}

// --- Token injection ---

async function injectToken(page: Page, captcha: CaptchaInfo, token: string): Promise<void> {
  switch (captcha.type) {
    case 'recaptcha_v2':
    case 'recaptcha_v3':
      await page.evaluate(INJECT_RECAPTCHA_JS, token);
      break;
    case 'hcaptcha':
      await page.evaluate(INJECT_HCAPTCHA_JS, token);
      break;
    case 'turnstile':
      await page.evaluate(INJECT_TURNSTILE_JS, token);
      break;
  }
}

// --- Cloudflare Challenge ---

async function isCloudflareChallenge(page: Page): Promise<boolean> {
  try {
    return await page.evaluate(IS_CHALLENGE_PAGE_JS);
  } catch {
    return false;
  }
}

async function solveCloudflareChallenge(
  page: Page,
  solver: TwoCaptchaSolver,
  timeout?: number
): Promise<CaptchaSolveResult> {
  // Wait for sitekey data to appear
  let sitekeyData: { sitekey: string; action?: string; data?: string; pagedata?: string } | null =
    null;

  for (let i = 0; i < 20; i++) {
    try {
      sitekeyData = await page.evaluate(EXTRACT_SITEKEY_JS);
    } catch {
      // ignore
    }
    if (sitekeyData?.sitekey) break;
    await new Promise((r) => setTimeout(r, 1000));
  }

  if (!sitekeyData?.sitekey) {
    return {
      type: 'cloudflare_challenge',
      sitekey: null,
      solved: false,
      error: 'Could not extract sitekey from Cloudflare challenge page',
    };
  }

  if (sitekeyData.sitekey === '__CF_MANAGED_CHALLENGE__') {
    return {
      type: 'cloudflare_challenge',
      sitekey: null,
      solved: false,
      error: 'Cloudflare managed challenge detected but Turnstile not rendered. Try with --headed.',
    };
  }

  const sitekey = sitekeyData.sitekey;
  const extraData: Record<string, string | undefined> = {
    action: sitekeyData.action,
    cData: sitekeyData.data,
    chlPageData: sitekeyData.pagedata,
  };

  try {
    const token = await solver.solveCloudflareChallenge(sitekey, page.url(), extraData, timeout);

    await page.evaluate(CALL_CALLBACK_JS, token);

    // Wait for challenge to be bypassed
    try {
      await page.waitForFunction("() => document.title !== 'Just a moment...'", { timeout: 20000 });
    } catch {
      // may have already navigated
    }

    const stillChallenge = await isCloudflareChallenge(page);
    if (!stillChallenge) {
      return {
        type: 'cloudflare_challenge',
        sitekey,
        solved: true,
        captchaId: solver.lastCaptchaId ?? undefined,
      };
    }

    await solver.reportBad();
    return {
      type: 'cloudflare_challenge',
      sitekey,
      solved: false,
      error: 'Token submitted but challenge not bypassed (reported bad)',
    };
  } catch (e) {
    return {
      type: 'cloudflare_challenge',
      sitekey,
      solved: false,
      error: String(e instanceof Error ? e.message : e),
    };
  }
}

// --- Main orchestrator ---

export async function solveCaptcha(
  page: Page,
  options?: { timeout?: number }
): Promise<CaptchaSolveResult> {
  const apiKey = getCaptchaApiKey();
  if (!apiKey) {
    return {
      type: 'recaptcha_v2',
      sitekey: null,
      solved: false,
      error:
        'No captcha API key configured. Set AGENT_BROWSER_CAPTCHA_API_KEY or TWOCAPTCHA_API_KEY environment variable.',
    };
  }

  const solver = new TwoCaptchaSolver(apiKey);
  const timeout = options?.timeout;

  // Check Cloudflare Challenge first
  if (await isCloudflareChallenge(page)) {
    return solveCloudflareChallenge(page, solver, timeout);
  }

  // Standard captcha detection
  const captcha = await detectCaptcha(page);
  if (!captcha) {
    return {
      type: 'recaptcha_v2',
      sitekey: null,
      solved: false,
      error: 'No captcha detected on this page',
    };
  }

  try {
    const startTime = Date.now();
    const token = await solver.solve(captcha, timeout);
    await injectToken(page, captcha, token);
    const elapsed = ((Date.now() - startTime) / 1000).toFixed(1);

    return {
      type: captcha.type,
      sitekey: captcha.sitekey,
      solved: true,
      captchaId: solver.lastCaptchaId ?? undefined,
    };
  } catch (e) {
    return {
      type: captcha.type,
      sitekey: captcha.sitekey,
      solved: false,
      error: String(e instanceof Error ? e.message : e),
    };
  }
}

export async function reportBadCaptcha(
  captchaId: string
): Promise<{ reported: boolean; captchaId: string; error?: string }> {
  const apiKey = getCaptchaApiKey();
  if (!apiKey) {
    return {
      reported: false,
      captchaId,
      error:
        'No captcha API key configured. Set AGENT_BROWSER_CAPTCHA_API_KEY or TWOCAPTCHA_API_KEY environment variable.',
    };
  }

  const solver = new TwoCaptchaSolver(apiKey);
  return (await solver.reportBad(captchaId)) as {
    reported: boolean;
    captchaId: string;
    error?: string;
  };
}
