import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

SCRIPT = Path(__file__).with_name("mcp_stdio.py")


def make_pdf(lines):
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>",
               b"<< /Type /Pages /Kids [" + b" ".join(
                   f"{4+2*i} 0 R".encode() for i in range(len(lines))) +
               f"] /Count {len(lines)} >>".encode(),
               b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    for i, page in enumerate(lines):
        objects.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {5+2*i} 0 R >>".encode())
        stream = b"BT /F1 14 Tf 50 700 Td " + b" 0 -22 Td ".join(
            b"(" + line.encode() + b") Tj" for line in page) + b" ET"
        objects.append(f"<< /Length {len(stream)} >>\nstream\n".encode() + stream + b"\nendstream")
    data = b"%PDF-1.4\n"
    offsets = [0]
    for i, obj in enumerate(objects, 1):
        offsets.append(len(data))
        data += f"{i} 0 obj\n".encode() + obj + b"\nendobj\n"
    xref = len(data)
    data += f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode()
    data += b"".join(f"{x:010d} 00000 n \n".encode() for x in offsets[1:])
    return data + f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()


class TestMCP(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.grants = []
        self.data = make_pdf([["Invoice: ABC-42", "Count: 7", "Paid: true"],
                              ["Second page"], ["Third page"]])
        self.add_doc("alpha", "alice", "doc://invoice", "one.pdf", self.data, "pdf")
        self.add_doc("beta", "bob", "doc://invoice", "two.txt", b"Private beta\fBeta second", "text")
        self.write_grants()

    def add_doc(self, tenant, principal, uri, filename, data, kind):
        (self.root / filename).write_bytes(data)
        self.grants.append(dict(tenant=tenant, principal=principal, uri=uri, file=filename,
                                sha256=hashlib.sha256(data).hexdigest(), kind=kind,
                                tools=["parse_doc", "extract_schema"], expires_at=int(time.time())+600))

    def write_grants(self):
        (self.root / "grants.json").write_text(json.dumps({"grants": self.grants}))

    def client(self, tenant="alpha", principal="alice", init=True):
        p = subprocess.Popen([sys.executable, str(SCRIPT), "--root", str(self.root),
                              "--tenant", tenant, "--principal", principal],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env={**os.environ, "R34_MCP_CURSOR_KEY": "a2"*32})
        def finish():
            if p.poll() is None:
                p.stdin.close()
                p.wait(timeout=5)
            else:
                p.stdin.close()
            p.stdout.close()
            p.stderr.close()
        self.addCleanup(finish)
        if init:
            result = self.rpc(p, "initialize", {"protocolVersion":"2025-11-25", "capabilities":{}, "clientInfo":{"name":"fixture","version":"1"}})
            self.assertEqual(result["result"]["protocolVersion"], "2025-11-25")
            self.send(p, {"jsonrpc":"2.0","method":"notifications/initialized"})
        return p

    def send(self, p, obj):
        p.stdin.write(json.dumps(obj).encode()+b"\n")
        p.stdin.flush()

    def rpc(self, p, method, params=None):
        self.send(p, {"jsonrpc":"2.0","id":1,"method":method,"params":params or {}})
        line = p.stdout.readline()
        if not line:
            self.fail_test_process(p)
        return json.loads(line)

    def fail_test_process(self, p):
        raise AssertionError("MCP subprocess terminated before replying: " + p.stderr.read().decode())

    def tool(self, p, name="parse_doc", **args):
        return self.rpc(p, "tools/call", {"name":name,"arguments":{"document_uri":"doc://invoice",**args}})["result"]

    def ok(self, result):
        self.assertFalse(result["isError"], result)
        self.assertEqual(json.loads(result["content"][0]["text"]), result["structuredContent"])
        return result["structuredContent"]

    def rejected(self, result):
        self.assertTrue(result["isError"], result)
        self.assertNotIn("structuredContent", result)

    def test_protocol_and_actual_pdf_pagination(self):
        p = self.client(init=False)
        self.assertIn("error", self.rpc(p, "tools/list"))
        self.rpc(p, "initialize", {"protocolVersion":"2025-11-25"})
        self.send(p, {"jsonrpc":"2.0","method":"notifications/initialized"})
        tools = self.rpc(p, "tools/list")["result"]["tools"]
        self.assertEqual([t["name"] for t in tools], ["parse_doc","extract_schema"])
        first = self.ok(self.tool(p, page_size=2))
        self.assertEqual(first["source_sha256"], hashlib.sha256(self.data).hexdigest())
        self.assertEqual(first["total_pages"], 3)
        self.assertIn("Invoice: ABC-42", first["pages"][0]["text"])
        self.assertEqual(first["pages"][1]["page"], 2)
        last = self.ok(self.tool(p, page_size=2, cursor=first["next_cursor"]))
        self.assertIn("Third page", last["pages"][0]["text"])
        self.assertIsNone(last["next_cursor"])
        self.assertEqual(last["pages"][0]["text_sha256"], hashlib.sha256(last["pages"][0]["text"].encode()).hexdigest())

    def test_scope_and_cursor_tampering(self):
        p = self.client()
        token = self.ok(self.tool(p))["next_cursor"]
        b = self.client("beta", "bob")
        self.assertIn("Private beta", self.ok(self.tool(b))["pages"][0]["text"])
        self.rejected(self.tool(b, cursor=token))
        self.rejected(self.tool(p, cursor=token[:-1]+("0" if token[-1]!="0" else "1")))
        self.rejected(self.tool(p, cursor=token, page_size=2))
        self.rejected(self.tool(self.client("alpha","mallory")))
        for args in ({"document_uri":"file:///etc/passwd"}, {"document_uri":"doc://no"}, {"tenant":"beta"}, {"firewall_passed":True}, {"page_size":True}):
            self.rejected(self.tool(p, **args))

    def test_revocation_expiry_change_and_replay(self):
        p = self.client()
        token = self.ok(self.tool(p))["next_cursor"]
        old = self.grants[0].copy()
        self.grants[0]["tools"] = ["extract_schema"]
        self.write_grants()
        self.rejected(self.tool(p, cursor=token))
        self.grants[0] = {**old,"expires_at":0}
        self.write_grants()
        self.rejected(self.tool(p))
        self.grants[0] = old
        self.write_grants()
        (self.root/"one.pdf").write_bytes(b"%PDF-1.4 invalid")
        self.rejected(self.tool(p, cursor=token))

    def test_real_schema_extraction(self):
        p = self.client()
        fields = [{"name":"invoice","label":"Invoice","type":"string"},
                  {"name":"count","label":"Count","type":"integer"},
                  {"name":"paid","label":"Paid","type":"boolean"}]
        result = self.ok(self.tool(p,"extract_schema",fields=fields))
        self.assertEqual(result["fields"], {"invoice":"ABC-42","count":7,"paid":True})
        self.assertEqual(result["evidence"]["count"]["page"], 1)
        for f in ([{**fields[1],"type":"boolean"}], [{**fields[0],"label":"Missing"}], [fields[0],fields[0]]):
            self.rejected(self.tool(p,"extract_schema",fields=f))
        self.rejected(self.tool(p,"extract_schema",fields=fields,start_page=2))

    def test_no_arbitrary_file_or_blank_scan(self):
        self.add_doc("alpha","alice","doc://blank","blank.pdf",make_pdf([[]]),"pdf")
        self.add_doc("alpha","alice","doc://bad","bad.pdf",b"%PDF-1.7 corrupt","pdf")
        self.add_doc("alpha","alice","doc://link","link.txt",b"secret","text")
        (self.root/"link.txt").unlink()
        (self.root/"link.txt").symlink_to("two.txt")
        self.write_grants()
        p = self.client()
        for uri in ["doc://blank","doc://bad","doc://link"]:
            self.rejected(self.tool(p, document_uri=uri))
        self.rejected(self.tool(p,"shell_exec"))
        self.assertEqual(set(x.name for x in self.root.iterdir()), {"one.pdf","two.txt","blank.pdf","bad.pdf","link.txt","grants.json"})

    def test_large_pdf_cursor_chain_and_policy_change(self):
        self.add_doc("alpha","alice","doc://many","many.pdf",
                     make_pdf([[f"Page {i}"] for i in range(1,51)]),"pdf")
        self.write_grants()
        p = self.client()
        received = []
        args = {"document_uri":"doc://many","page_size":5}
        while True:
            result = self.ok(self.tool(p, **args))
            self.assertEqual(result["total_pages"], 50)
            received.extend((page["page"],page["text"].strip()) for page in result["pages"])
            if not result["next_cursor"]:
                break
            args["cursor"] = result["next_cursor"]
        self.assertEqual(received, [(i, f"Page {i}") for i in range(1,51)])
        args.pop("cursor")
        token = self.ok(self.tool(p, **args))["next_cursor"]
        self.grants[-1]["expires_at"] += 1
        self.write_grants()
        self.rejected(self.tool(p, cursor=token, **args))

    def test_ambiguous_and_oversized_text(self):
        self.add_doc("alpha","alice","doc://dup","dup.txt",b"Count: 7\nCount: 8","text")
        self.add_doc("alpha","alice","doc://huge","huge.txt",b"x"*32769,"text")
        self.write_grants()
        p = self.client()
        self.rejected(self.tool(p, "extract_schema", document_uri="doc://dup",
                            fields=[{"name":"count","label":"Count","type":"integer"}]))
        self.rejected(self.tool(p, document_uri="doc://huge"))
        self.assertIn("error", self.rpc(p,"unknown"))


if __name__ == "__main__":
    unittest.main()
