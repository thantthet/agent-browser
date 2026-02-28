import type { BrowserContext } from 'playwright-core';

/**
 * No-op stub that replaces devtools-detector libraries.
 * Exposes the same API surface so callers silently get false negatives.
 */
const DEVTOOLS_DETECTOR_STUB_JS = `\
(function(){
  var noop = function(){};
  var detector = {
    isOpen: false,
    launch: noop,
    stop: noop,
    isLaunch: function(){ return false; },
    setDetectDelay: noop,
    addListener: noop,
    removeListener: noop
  };
  Object.defineProperty(window, 'devtoolsDetector', {
    get: function(){ return detector; },
    set: noop,
    configurable: false
  });
  if(typeof module !== 'undefined' && module.exports) module.exports = detector;
})();
`;

/**
 * Neutralizer that patches Function constructor to strip debugger statements
 * and freezes devtoolsFormatters to prevent detection via custom formatters.
 */
const DEVTOOLS_DETECTOR_NEUTRALIZER_JS = `\
(function(){
  var _origFnCtor = Function.prototype.constructor;
  Function.prototype.constructor = function() {
    var args = Array.prototype.slice.call(arguments);
    for (var i = 0; i < args.length; i++) {
      if (typeof args[i] === 'string') args[i] = args[i].replace(/\\bdebugger\\b/g, '');
    }
    return _origFnCtor.apply(this, args);
  };
  var _origFn = Function;
  window.Function = function() {
    var args = Array.prototype.slice.call(arguments);
    for (var i = 0; i < args.length; i++) {
      if (typeof args[i] === 'string') args[i] = args[i].replace(/\\bdebugger\\b/g, '');
    }
    return _origFn.apply(this, args);
  };
  window.Function.prototype = _origFn.prototype;

  Object.defineProperty(window, 'devtoolsFormatters', {
    get: function(){ return undefined; },
    set: function(){},
    configurable: false
  });
})();
`;

/**
 * Combined init script: stub + neutralizer.
 * Runs via addInitScript which executes before any page script and bypasses CSP.
 */
const COMBINED_INIT_SCRIPT = DEVTOOLS_DETECTOR_STUB_JS + '\n' + DEVTOOLS_DETECTOR_NEUTRALIZER_JS;

/**
 * Set up devtools detection bypass on a browser context.
 *
 * Uses three layers:
 * 1. addInitScript — injects the stub and neutralizer before any page JS runs,
 *    bypassing CSP. This is the primary defense.
 * 2. A catch-all route that strips CSP headers from HTML responses so the
 *    init script isn't blocked by strict policies.
 * 3. A targeted route matching devtools-detector library URLs that replaces
 *    the response with a no-op stub.
 */
export async function setupDevtoolsBypass(context: BrowserContext): Promise<void> {
  // Layer 1: Init script — runs before any page JS, bypasses CSP
  await context.addInitScript(COMBINED_INIT_SCRIPT);

  // Layer 2: Strip CSP headers that might interfere with page behavior
  await context.route('**/*', async (route) => {
    const resourceType = route.request().resourceType();
    if (resourceType !== 'document') {
      await route.fallback();
      return;
    }

    let response;
    try {
      response = await route.fetch();
    } catch {
      await route.fallback();
      return;
    }

    const headers = { ...response.headers() };
    delete headers['content-security-policy'];
    delete headers['content-security-policy-report-only'];

    await route.fulfill({ response, headers });
  });

  // Layer 3: Replace devtools-detector library scripts with stub
  // Registered last so Playwright checks it first (reverse order).
  await context.route(/devtools[-_]?detect/i, async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/javascript',
      body: DEVTOOLS_DETECTOR_STUB_JS,
    });
  });
}
