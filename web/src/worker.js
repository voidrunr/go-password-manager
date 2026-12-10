importScripts("/wasm_exec.js");

var ready = false;
var queue = [];

self.onGophkeeperReady = function () {
  ready = true;
  var buffered = queue;
  queue = [];
  buffered.forEach(handle);
};

self.onmessage = function (event) {
  if (ready) {
    handle(event);
  } else {
    queue.push(event);
  }
};

function handle(event) {
  var data = event.data || {};
  try {
    var response = self.gophkeeper.call(data.op, data.payload);
    self.postMessage({
      id: data.id,
      ok: !!response.ok,
      result: response.result || "",
      error: response.error || "",
    });
  } catch (err) {
    self.postMessage({ id: data.id, ok: false, result: "", error: String(err) });
  }
}

var go = new Go();
WebAssembly.instantiateStreaming(fetch("/crypto.wasm"), go.importObject)
  .then(function (result) {
    go.run(result.instance);
  })
  .catch(function (err) {
    self.postMessage({ id: 0, ok: false, result: "", error: "WASM load failed: " + err });
  });
