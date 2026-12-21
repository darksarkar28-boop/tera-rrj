const status = document.querySelector("#queue-status");
const connection = document.querySelector("#connection");
const review = document.querySelector("#review");
const clear = document.querySelector("#clear");
const key = "sample-a";

function updateConnection() {
  connection.textContent = navigator.onLine ? "Online" : "Offline • actions stay on this device";
}
updateConnection();
window.addEventListener("online", updateConnection);
window.addEventListener("offline", updateConnection);

function openQueue() {
  return new Promise((resolve, reject) => {
    const opening = indexedDB.open("tera-rrj-f34-demo:" + new URL("./", location.href).pathname, 1);
    opening.onupgradeneeded = () => opening.result.createObjectStore("reviews", {keyPath: "sample"});
    opening.onsuccess = () => resolve(opening.result);
    opening.onerror = () => reject(opening.error);
    opening.onblocked = () => reject(new Error("Queue upgrade blocked"));
  });
}

async function action(db, mode, fn) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction("reviews", mode);
    const req = fn(tx.objectStore("reviews"));
    tx.oncomplete = () => resolve(req.result);
    tx.onabort = () => reject(tx.error || new Error("Review write aborted"));
  });
}

async function start() {
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("./sw.js").catch(() => {
      connection.textContent = "Offline page caching unavailable";
    });
  }
  const db = await openQueue();
  async function render() {
    const entry = await action(db, "readonly", store => store.get(key));
    status.textContent = entry ? "Review saved on this device" : "No pending review";
    review.disabled = Boolean(entry);
    clear.disabled = !entry;
  }
  async function write(fn) {
    review.disabled = clear.disabled = true;
    try {
      await action(db, "readwrite", fn);
      await render();
    } catch {
      status.textContent = "Could not change the local review";
      review.disabled = clear.disabled = false;
    }
  }
  review.addEventListener("click", () => write(store => store.put({ sample: key, reviewed: true })));
  clear.addEventListener("click", () => write(store => store.delete(key)));
  await render();
}

start().catch(() => { status.textContent = "Local review storage unavailable"; });
