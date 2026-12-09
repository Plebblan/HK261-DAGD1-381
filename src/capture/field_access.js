// Track JSON properties read by page code, grouped by the API response URL.
(() => {
  const fieldsByUrl = new Map();
  const proxies = new WeakMap();

  function track(value, url, path = "$") {
    if (value === null || typeof value !== "object") return value;
    const prototype = Object.getPrototypeOf(value);
    if (!Array.isArray(value) && prototype !== Object.prototype) return value;
    if (proxies.has(value)) return proxies.get(value);

    const proxy = new Proxy(value, {
      get(target, key, receiver) {
        if (typeof key === "symbol" || key === "then") {
          return Reflect.get(target, key, receiver);
        }
        const fieldPath = `${path}.${String(key)}`;
        if (!fieldsByUrl.has(url)) fieldsByUrl.set(url, new Set());
        fieldsByUrl.get(url).add(fieldPath);
        return track(Reflect.get(target, key, receiver), url, fieldPath);
      },
    });
    proxies.set(value, proxy);
    return proxy;
  }

  const nativeFetch = window.fetch.bind(window);
  window.fetch = async (...args) => {
    const response = await nativeFetch(...args);
    const responseUrl = response.url || String(args[0]);
    const nativeJson = response.json.bind(response);
    response.json = () => nativeJson().then((payload) => track(payload, responseUrl));
    return response;
  };

  window.__field_access__ = {
    snapshot() {
      return Object.fromEntries(
        Array.from(fieldsByUrl, ([url, fields]) => [url, Array.from(fields).sort()]),
      );
    },
  };
})();
