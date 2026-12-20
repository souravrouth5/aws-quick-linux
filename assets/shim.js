/* aws-quick-linux preload transport shim.
 *
 * Injected (at document start, ahead of the extracted official preload.js)
 * into the WebKitGTK window. It provides the tiny slice of the Electron API
 * that preload.js touches — require("electron").ipcRenderer.{invoke,send,on,
 * once,removeListener,sendSync} and contextBridge.exposeInMainWorld — backed
 * by postMessage to the Rust shell (handler name: quickworkBridge).
 * The Rust side replies by evaluating window.__qwResolve/__qwReject and
 * pushes events via window.__qwEmit(channel, argsArray).
 * __QW_ENV_JSON__ is replaced by the Rust shell with the process env map
 * preload.js expects (APP_VERSION, APP_CHANNEL, *_PORT, ...).
 */
(function () {
  "use strict";
  var callbacks = new Map();
  var listeners = new Map();
  var nextId = 1;

  window.__qwResolve = function (id, json) {
    var p = callbacks.get(id);
    if (!p) return;
    callbacks.delete(id);
    try { p.resolve(json == null ? null : JSON.parse(json)); } catch (e) { p.resolve(null); }
  };
  window.__qwReject = function (id, message) {
    var p = callbacks.get(id);
    if (!p) return;
    callbacks.delete(id);
    p.reject(new Error(String(message || "ipc error")));
  };
  window.__qwEmit = function (channel, args) {
    var set = listeners.get(channel);
    if (!set) return;
    var arr = args || [];
    set.forEach(function (fn) { try { fn.apply(null, [{ sender: {} }].concat(arr)); } catch (e) { console.warn(e); } });
  };

  function post(kind, channel, args, id) {
    var handler = window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.quickworkBridge;
    if (!handler) return Promise.reject(new Error("quickworkBridge unavailable"));
    var msg = { kind: kind, channel: channel, args: args || [] };
    if (id != null) msg.id = id;
    handler.postMessage(JSON.stringify(msg));
    return Promise.resolve();
  }

  var ipcRenderer = {
    invoke: function (channel) {
      var args = Array.prototype.slice.call(arguments, 1);
      var id = nextId++;
      return new Promise(function (resolve, reject) {
        callbacks.set(id, { resolve: resolve, reject: reject });
        post("invoke", channel, args, id).catch(function (e) {
          callbacks.delete(id);
          reject(e);
        });
      });
    },
    invokeWithReply: function (channel) { return ipcRenderer.invoke.apply(null, arguments); },
    send: function (channel) { post("send", channel, Array.prototype.slice.call(arguments, 1), null); },
    sendSync: function (channel) {
      // preload.js reads these synchronously at load time.
      if (channel === "get-local-setup-status") return null;
      if (channel === "window:get-context") return { role: "primary" };
      return null;
    },
    on: function (channel, fn) {
      if (!listeners.has(channel)) listeners.set(channel, new Set());
      listeners.get(channel).add(fn);
      return ipcRenderer;
    },
    once: function (channel, fn) {
      var wrap = function () { ipcRenderer.removeListener(channel, wrap); fn.apply(null, arguments); };
      return ipcRenderer.on(channel, wrap);
    },
    removeListener: function (channel, fn) {
      var set = listeners.get(channel);
      if (set) set.delete(fn);
      return ipcRenderer;
    },
    removeAllListeners: function (channel) {
      if (channel) listeners.delete(channel); else listeners.clear();
      return ipcRenderer;
    },
  };

  var electron = {
    ipcRenderer: ipcRenderer,
    contextBridge: {
      exposeInMainWorld: function (name, obj) { window[name] = obj; },
    },
    // preload.js reads electron.webFrame only for the (lazy) spellcheck bridge.
    webFrame: {
      isWordMisspelled: function () { return false; },
      getWordSuggestions: function () { return []; },
    },
  };

  window.require = function (name) {
    if (name === "electron") return electron;
    throw new Error("module not available in aws-quick-linux shim: " + name);
  };
  // Electron's preload/renderer use __quickwork_native_fetch for authenticated
  // local outpost calls (e.g. /local/allowed_folders). The Rust loopback proxy
  // adds the bearer token origin-side, so plain same-origin fetch suffices.
  if (typeof window.fetch === "function" && !window.__quickwork_native_fetch) {
    window.__quickwork_native_fetch = window.fetch.bind(window);
  }
  window.process = {
    env: __QW_ENV_JSON__,
    platform: "linux",
    argv: [],
    // Used by preload's reportRendererHealth (heartbeat); values are in KB.
    getHeapStatistics: function () {
      return { usedHeapSize: 0, totalHeapSize: 0, heapSizeLimit: 0 };
    },
    versions: { node: "22.12.0", electron: "43.8.7", chrome: "150.0.7871.250" },
  };

  // AIDP chat WebSocket helper. For an AIDP cell host, Electron main injects
  // `Authorization: Bearer` on the upgrade so the renderer intentionally omits
  // `?token=` (enterpriseChatUpgrade.js / RYe in connectionStore). WebKitGTK has
  // no per-request header hook, so when that URL arrives without a token we
  // fetch the SNCS session through the bridge and append `&token=<jwt>`.
  (function () {
    var NativeWS = window.WebSocket;
    if (typeof NativeWS !== "function") return;
    // Same shape as the renderer's AIDP zone check (tb/AYe in startup).
    var AIDP_HOST =
      /^(?!xn--)[a-z0-9-]{1,63}\.dp\.appintegrations\.[a-z0-9-]{1,63}\.[a-z0-9-]{1,63}\.plato\.ai\.aws\.dev$/;
    function needsToken(url) {
      try {
        var u = new URL(url, window.location.href);
        if (u.protocol !== "wss:" && u.protocol !== "ws:") return false;
        if (!AIDP_HOST.test(u.hostname.toLowerCase())) return false;
        if (u.pathname.indexOf("/streaming/quickwork-chat-bidirectional-stream") < 0) return false;
        return !/[?&]token=/.test(u.search);
      } catch (e) {
        return false;
      }
    }
    function QwWebSocket(url, protocols) {
      url = String(url);
      if (!needsToken(url)) {
        return protocols === undefined ? new NativeWS(url) : new NativeWS(url, protocols);
      }
      var self = {};
      var real = null;
      var closed = false;
      var pending = [];
      var listeners = {};
      var binaryType = "blob";
      self.url = url;
      self.readyState = 0;
      self.bufferedAmount = 0;
      self.onopen = null;
      self.onmessage = null;
      self.onclose = null;
      self.onerror = null;
      Object.defineProperty(self, "binaryType", {
        enumerable: true,
        get: function () {
          return real ? real.binaryType : binaryType;
        },
        set: function (v) {
          binaryType = v;
          if (real) real.binaryType = v;
        },
      });
      self.send = function (data) {
        if (real && real.readyState === 1) real.send(data);
        else if (!closed) pending.push(data);
      };
      self.close = function (code, reason) {
        if (closed) return;
        closed = true;
        self.readyState = 2;
        if (real) {
          try {
            code !== undefined ? real.close(code, reason) : real.close();
          } catch (e) {
            try {
              real.close();
            } catch (e2) {}
          }
        } else {
          self.readyState = 3;
        }
      };
      self.addEventListener = function (type, fn, opts) {
        if (real) {
          real.addEventListener(type, fn, opts);
          return;
        }
        (listeners[type] = listeners[type] || []).push({ fn: fn, opts: opts });
      };
      self.removeEventListener = function (type, fn, opts) {
        if (real) {
          real.removeEventListener(type, fn, opts);
          return;
        }
        var arr = listeners[type];
        if (arr) listeners[type] = arr.filter(function (x) { return x.fn !== fn; });
      };
      function openWith(u) {
        if (closed) return;
        try {
          real = new NativeWS(u);
        } catch (e) {
          self.readyState = 3;
          if (typeof self.onerror === "function") self.onerror.call(self, e);
          if (typeof self.onclose === "function") self.onclose.call(self, { code: 1006, reason: "", wasClean: false });
          return;
        }
        real.binaryType = binaryType;
        real.onopen = function (ev) {
          self.readyState = 1;
          while (pending.length && real.readyState === 1) {
            try {
              real.send(pending.shift());
            } catch (e) {
              break;
            }
          }
          if (typeof self.onopen === "function") {
            try { self.onopen.call(self, ev); } catch (e) {}
          }
        };
        real.onmessage = function (ev) {
          if (typeof self.onmessage === "function") self.onmessage.call(self, ev);
        };
        real.onerror = function (ev) {
          if (typeof self.onerror === "function") self.onerror.call(self, ev);
        };
        real.onclose = function (ev) {
          self.readyState = 3;
          if (typeof self.onclose === "function") self.onclose.call(self, ev);
        };
        Object.keys(listeners).forEach(function (type) {
          (listeners[type] || []).forEach(function (x) {
            try {
              real.addEventListener(type, x.fn, x.opts);
            } catch (e) {}
          });
        });
      }
      ipcRenderer.invoke("get-sncs-jwt").then(
        function (sess) {
          if (closed) return;
          if (sess && sess.jwt) {
            var sep = url.indexOf("?") >= 0 ? "&" : "?";
            openWith(url + sep + "token=" + encodeURIComponent(sess.jwt));
          } else {
            openWith(url);
          }
        },
        function () {
          if (!closed) openWith(url);
        }
      );
      return self;
    }
    QwWebSocket.prototype = NativeWS.prototype;
    ["CONNECTING", "OPEN", "CLOSING", "CLOSED"].forEach(function (k) {
      try {
        QwWebSocket[k] = NativeWS[k];
      } catch (e) {}
    });
    window.WebSocket = QwWebSocket;
  })();
})();
