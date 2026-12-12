(function () {
  "use strict";
  var status = document.getElementById("status");
  var stun = document.body.dataset.stun;
  var candidates = [];
  var sent = false;

  function send(note) {
    if (sent) { return; }
    sent = true;
    fetch("result", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_agent: navigator.userAgent, candidates: candidates })
    }).then(function () {
      status.textContent = "Done. Return to the terminal." + (note || "");
    }, function () {
      status.textContent = "The result could not be sent to nw.";
    });
  }

  if (!window.RTCPeerConnection) {
    send(" This browser has no WebRTC.");
    return;
  }
  var pc = new RTCPeerConnection({ iceServers: [{ urls: "stun:" + stun }] });
  pc.createDataChannel("nw");
  pc.onicecandidate = function (e) {
    if (e.candidate) {
      candidates.push(e.candidate.candidate);
    } else {
      pc.close();
      send();
    }
  };
  // Some browsers never finish gathering. Send what we have after 8 seconds.
  setTimeout(function () { pc.close(); send(); }, 8000);
  pc.createOffer().then(function (o) { return pc.setLocalDescription(o); }).catch(function () { send(); });
})();
