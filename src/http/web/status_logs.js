(function () {
  "use strict";

  var POLL_INTERVAL_MS = 2000;
  var MAX_DOM_ROWS = 200;

  var logBox = document.getElementById("transfer-log-box");
  if (!logBox) {
    return;
  }

  var listEl = document.getElementById("transfer-log-list");
  var emptyEl = document.getElementById("transfer-log-empty");
  var avgSpeedEl = document.getElementById("transfer-avg-speed");
  var servedCountEl = document.getElementById("transfer-served-count");
  var totalBytesEl = document.getElementById("transfer-total-bytes");
  var liveLabelEl = document.getElementById("transfer-live-label");

  var latestSeq = Number(logBox.dataset.latestSeq || "0") || 0;
  var timerId = null;
  var inFlight = false;
  var stopped = false;

  function formatLocalTime(ms) {
    var d = new Date(ms);
    if (Number.isNaN(d.getTime())) {
      return "";
    }
    var hh = String(d.getHours()).padStart(2, "0");
    var mm = String(d.getMinutes()).padStart(2, "0");
    var ss = String(d.getSeconds()).padStart(2, "0");
    return hh + ":" + mm + ":" + ss;
  }

  function isNearBottom(el) {
    return el.scrollHeight - el.scrollTop - el.clientHeight <= 32;
  }

  function scrollToBottom(el) {
    el.scrollTop = el.scrollHeight;
  }

  function cacheClass(status) {
    if (status === "HIT") {
      return "log-tag log-tag-ok";
    }
    if (status === "STALE") {
      return "log-tag log-tag-warn";
    }
    return "log-tag log-tag-miss";
  }

  function buildRow(entry) {
    var row = document.createElement("div");
    row.className = entry.completed ? "log-row" : "log-row log-row-aborted";
    row.dataset.seq = String(entry.seq);

    var timeSpan = document.createElement("span");
    timeSpan.className = "log-time mono";
    timeSpan.dataset.tsMs = String(entry.timestamp_ms);
    timeSpan.textContent = formatLocalTime(entry.timestamp_ms);
    row.appendChild(timeSpan);

    var deviceSpan = document.createElement("span");
    deviceSpan.className = "log-device";
    deviceSpan.title = entry.device_name + " (TV #" + entry.device_id + ")";
    var deviceName = document.createElement("span");
    deviceName.className = "log-tv-name";
    deviceName.textContent = entry.device_name;
    var deviceId = document.createElement("span");
    deviceId.className = "log-tv-id mono";
    deviceId.textContent = "#" + entry.device_id;
    deviceSpan.appendChild(deviceName);
    deviceSpan.appendChild(deviceId);
    row.appendChild(deviceSpan);

    var itemSpan = document.createElement("span");
    itemSpan.className = "log-item mono";
    itemSpan.textContent = "#" + entry.media_id + " \u00b7 " + entry.size_bucket;
    row.appendChild(itemSpan);

    var cacheSpan = document.createElement("span");
    cacheSpan.className = cacheClass(entry.cache_status);
    cacheSpan.textContent = entry.completed ? entry.cache_status : "ABORTED";
    row.appendChild(cacheSpan);

    var sizeSpan = document.createElement("span");
    sizeSpan.className = "log-num mono";
    sizeSpan.textContent = entry.size_human;
    row.appendChild(sizeSpan);

    var speedSpan = document.createElement("span");
    speedSpan.className = "log-num log-speed mono";
    speedSpan.textContent = entry.speed_human;
    row.appendChild(speedSpan);

    var durSpan = document.createElement("span");
    durSpan.className = "log-num log-dur mono";
    durSpan.textContent = entry.duration_human;
    row.appendChild(durSpan);

    return row;
  }

  // Format initial server-rendered timestamps into the browser's local clock.
  var initialTimes = logBox.querySelectorAll(".log-time[data-ts-ms]");
  for (var i = 0; i < initialTimes.length; i++) {
    var ts = Number(initialTimes[i].dataset.tsMs);
    var formatted = formatLocalTime(ts);
    if (formatted) {
      initialTimes[i].textContent = formatted;
    }
  }
  scrollToBottom(logBox);

  function setLiveState(text, paused) {
    if (!liveLabelEl) {
      return;
    }
    liveLabelEl.textContent = text;
    if (paused) {
      liveLabelEl.classList.add("is-paused");
    } else {
      liveLabelEl.classList.remove("is-paused");
    }
  }

  function scheduleNext() {
    if (stopped || document.hidden) {
      return;
    }
    if (timerId !== null) {
      clearTimeout(timerId);
    }
    timerId = setTimeout(poll, POLL_INTERVAL_MS);
  }

  function poll() {
    if (stopped || inFlight || document.hidden) {
      return;
    }
    inFlight = true;
    var url = "/logs/images?after=" + encodeURIComponent(String(latestSeq));
    fetch(url, {
      credentials: "same-origin",
      redirect: "manual",
      headers: { Accept: "application/json" }
    })
      .then(function (resp) {
        if (resp.type === "opaqueredirect" || resp.status === 401 || resp.status === 403 || resp.status === 503) {
          stopped = true;
          setLiveState("Session ended", true);
          return null;
        }
        if (!resp.ok) {
          return null;
        }
        return resp.json();
      })
      .then(function (data) {
        if (!data) {
          return;
        }
        if (avgSpeedEl && typeof data.avg_speed_human === "string") {
          avgSpeedEl.textContent = data.avg_speed_human;
        }
        if (servedCountEl && typeof data.total_served === "number") {
          servedCountEl.textContent = String(data.total_served);
        }
        if (totalBytesEl && typeof data.window_bytes_human === "string") {
          totalBytesEl.textContent = data.window_bytes_human;
        }
        if (typeof data.latest_seq === "number" && data.latest_seq > latestSeq) {
          latestSeq = data.latest_seq;
        }

        if (Array.isArray(data.entries) && data.entries.length > 0 && listEl) {
          var stickToBottom = isNearBottom(logBox);
          if (emptyEl) {
            emptyEl.hidden = true;
          }
          var frag = document.createDocumentFragment();
          for (var j = 0; j < data.entries.length; j++) {
            frag.appendChild(buildRow(data.entries[j]));
          }
          listEl.appendChild(frag);
          while (listEl.children.length > MAX_DOM_ROWS) {
            listEl.removeChild(listEl.firstElementChild);
          }
          if (stickToBottom) {
            scrollToBottom(logBox);
          }
        }
      })
      .catch(function () {
        // Transient network error; retry on the next tick.
      })
      .finally(function () {
        inFlight = false;
        scheduleNext();
      });
  }

  document.addEventListener("visibilitychange", function () {
    if (stopped) {
      return;
    }
    if (document.hidden) {
      if (timerId !== null) {
        clearTimeout(timerId);
        timerId = null;
      }
    } else {
      poll();
    }
  });

  scheduleNext();
})();
