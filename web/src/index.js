(function () {
  var worker = new Worker("/worker.js");
  var pending = new Map();
  var seq = 0;

  worker.onmessage = function (event) {
    var data = event.data || {};
    if (!data.id) {
      return;
    }
    var resolve = pending.get(data.id);
    if (resolve) {
      pending.delete(data.id);
      resolve(data);
    }
  };

  function callCrypto(op, payload) {
    return new Promise(function (resolve) {
      var id = ++seq;
      pending.set(id, resolve);
      worker.postMessage({ id: id, op: op, payload: payload });
    });
  }

  var node = document.getElementById("app");
  var app = window.Elm.Main.init({
    node: node,
    flags: {
      login: window.localStorage.getItem("gk.login") || "",
      clientId: window.localStorage.getItem("gk.clientId") || "",
    },
  });

  app.ports.cryptoRequest.subscribe(function (request) {
    callCrypto(request.op, request.payload).then(function (response) {
      app.ports.cryptoResponse.send({
        id: request.id,
        ok: !!response.ok,
        result: response.result || "",
        error: response.error || "",
      });
    });
  });

  document.addEventListener("change", function (event) {
    var target = event.target;
    if (!target || target.type !== "file" || !target.files || !target.files[0]) {
      return;
    }
    var file = target.files[0];
    var reader = new FileReader();
    reader.onload = function () {
      var text = String(reader.result || "");
      var comma = text.indexOf(",");
      app.ports.fileRead.send({
        name: file.name,
        base64: comma >= 0 ? text.slice(comma + 1) : "",
        error: comma >= 0 ? "" : "Could not read the file",
      });
    };
    reader.onerror = function () {
      app.ports.fileRead.send({ name: file.name, base64: "", error: "Could not read the file" });
    };
    reader.readAsDataURL(file);
  });

  app.ports.downloadFile.subscribe(function (file) {
    try {
      var binary = atob(file.base64);
      var bytes = new Uint8Array(binary.length);
      for (var i = 0; i < binary.length; i += 1) {
        bytes[i] = binary.charCodeAt(i);
      }
      var url = URL.createObjectURL(new Blob([bytes]));
      var link = document.createElement("a");
      link.href = url;
      link.download = file.name || "secret.bin";
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      setTimeout(function () {
        URL.revokeObjectURL(url);
      }, 1000);
    } catch (err) {
      window.alert("Download failed: " + err);
    }
  });

  app.ports.storeSession.subscribe(function (session) {
    if (session.login) {
      window.localStorage.setItem("gk.login", session.login);
    }
    if (session.clientId) {
      window.localStorage.setItem("gk.clientId", session.clientId);
    }
  });
})();
