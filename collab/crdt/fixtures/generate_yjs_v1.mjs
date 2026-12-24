// Fixture generator and independent reader check using yjs@13.6.27; no remote services.
import * as Y from 'yjs';
const doc = (id) => { const d = new Y.Doc(); d.clientID = id; return d; };
const hex = (bytes) => Buffer.from(bytes).toString('hex');
const binary = (input) => new Uint8Array(Buffer.from(input, 'hex'));
const origin = doc(101);
origin.getText('body').insert(0, 'hello');
const initial = Y.encodeStateAsUpdate(origin);
const vectorAfterInitial = Y.encodeStateVector(origin);
const left = doc(202);
const right = doc(303);
for (const peer of [left, right]) Y.applyUpdate(peer, initial);
left.getText('body').insert(5, ' world');
right.getText('body').insert(0, '→ ');
const leftUpdate = Y.encodeStateAsUpdate(left, vectorAfterInitial);
const rightUpdate = Y.encodeStateAsUpdate(right, vectorAfterInitial);
Y.applyUpdate(origin, leftUpdate);
Y.applyUpdate(origin, rightUpdate);
const vectorAfterEdits = Y.encodeStateVector(origin);
const withBoth = origin.getText('body').toString();
origin.getText('body').delete(2, 5);
const deletion = Y.encodeStateAsUpdate(origin, vectorAfterEdits);
const afterDeletion = origin.getText('body').toString();
const rustUpdate = process.argv[2];
if (rustUpdate !== undefined) {
  const peer = doc(404);
  Y.applyUpdate(peer, initial);
  Y.applyUpdate(peer, leftUpdate);
  Y.applyUpdate(peer, rightUpdate);
  Y.applyUpdate(peer, binary(rustUpdate));
  if (peer.getText('body').toString() !== afterDeletion) throw new Error('Rust update did not synchronize into Yjs');
  console.log('Yjs independently applied the Rust room delta');
} else {
  console.log(JSON.stringify({
    initial: hex(initial), left: hex(leftUpdate), right: hex(rightUpdate),
    vector_after_edits: hex(vectorAfterEdits), deletion: hex(deletion), with_both: withBoth, after_deletion: afterDeletion,
  }, null, 2));
}
