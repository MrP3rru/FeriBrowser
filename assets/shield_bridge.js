// Feri Browser - lightweight document_start bridge for SPA navigation and cosmetic styling.
(() => {
  if (window.__feriBridgeInstalled) return;
  window.__feriBridgeInstalled = true;

  const STYLE_ID = "__feri_cosmetic_style__";

  function applyCosmeticCss(cssText) {
    if (!cssText || typeof cssText !== "string") return;
    let styleEl = document.getElementById(STYLE_ID);
    if (!styleEl) {
      styleEl = document.createElement("style");
      styleEl.id = STYLE_ID;
      const parent = document.head || document.documentElement;
      if (parent) parent.appendChild(styleEl);
    }
    if (styleEl.textContent !== cssText) {
      styleEl.textContent = cssText;
    }
  }

  function notifyUrlChange(reason) {
    try {
      if (window.ipc && typeof window.ipc.postMessage === "function") {
        window.ipc.postMessage(
          JSON.stringify({
            type: "url_change",
            url: location.href,
            isTopFrame: window === window.top,
            reason,
          })
        );
      }
    } catch (_) {
      // Never break page scripts if IPC bridge is unavailable.
    }
  }

  // Expose minimal read-only helper for host-driven CSS updates.
  Object.defineProperty(window, "__feriApplyCosmeticCss", {
    value: applyCosmeticCss,
    writable: false,
    configurable: false,
    enumerable: false,
  });

  // Track SPA navigations (YouTube, Twitch, Reddit, etc.).
  const origPushState = history.pushState;
  history.pushState = function (...args) {
    const result = origPushState.apply(this, args);
    notifyUrlChange("pushState");
    return result;
  };

  const origReplaceState = history.replaceState;
  history.replaceState = function (...args) {
    const result = origReplaceState.apply(this, args);
    notifyUrlChange("replaceState");
    return result;
  };

  window.addEventListener("popstate", () => notifyUrlChange("popstate"), { passive: true });
  window.addEventListener("hashchange", () => notifyUrlChange("hashchange"), { passive: true });
  notifyUrlChange("document_start");
})();
