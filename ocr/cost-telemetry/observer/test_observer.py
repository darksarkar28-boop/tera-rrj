from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import fixture
import observer

RATES=dict(zip(observer.TIERS,[100,250]))
KEY=b"x"*32


def metrics(body):
    return {m["name"]:m for m in json.loads(body)["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]}


class Sink:
    def __init__(self,replies):
        self.bodies=[]
        self.replies=list(replies)
        outer=self
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                assert self.path=="/v1/metrics"
                outer.bodies.append(self.rfile.read(int(self.headers["Content-Length"])))
                code,body=outer.replies.pop(0) if outer.replies else (200,b"{}")
                self.send_response(code)
                self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self,*_):
                pass
        self.server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        self.port=self.server.server_port
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
    def close(self):
        self.server.shutdown();self.server.server_close();self.thread.join()


class TestObserver(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.pdf=self.root/"fixture.pdf"
        self.pdf.write_bytes(fixture.make())
        self.db=self.root/"stats.db"

    def store(self):
        return observer.Store(self.db,KEY,"synthetic-scope",RATES)

    def check_privacy(self,store):
        tokens=[fixture.CANARY.encode(),b"synthetic-scope",b"test-job-private",str(self.pdf).encode()]
        for path in self.root.glob("stats.db*"):
            data=path.read_bytes()
            for token in tokens:
                self.assertNotIn(token,data)
        for (body,) in store.db.execute("SELECT body FROM outbox"):
            for token in tokens:
                self.assertNotIn(token,body)

    def test_real_pdf_ocr_metrics_replay_and_scope(self):
        store=self.store()
        try:
            result=observer.observe(store,self.pdf,"test-job-private",0)
            self.assertEqual((result["pages"],result["errors"],result["estimated_cost_micros"]),(5,1,550))
            self.assertFalse(result["cer_known"])
            self.assertIsNone(result["first_alert_collector_ack_ms"])
            data=metrics(store.db.execute("SELECT body FROM outbox ORDER BY seq DESC LIMIT 1").fetchone()[0])
            pages=data["r34.document.pages"]["sum"]["dataPoints"]
            self.assertEqual([p["asInt"] for p in pages],["3","2"])
            conf=data["r34.document.ocr_word_confidence"]["histogram"]["dataPoints"][1]
            self.assertGreater(int(conf["count"]),0)
            self.assertEqual(int(conf["count"]),sum(map(int,conf["bucketCounts"])))
            p95=data["r34.document.page_latency_p95"]["gauge"]["dataPoints"]
            self.assertTrue(all(p["asDouble"]>0 for p in p95))
            self.assertEqual(data["r34.document.error_alert"]["gauge"]["dataPoints"][0]["asDouble"],1)
            self.check_privacy(store)
        finally:
            store.close()
        with self.assertRaises(observer.Refused):
            observer.Store(self.db,KEY,"other-tenant",RATES)
        with self.assertRaises(observer.Refused):
            observer.Store(self.db,KEY,"synthetic-scope",dict(zip(observer.TIERS,[100,251])))
        store=self.store()
        try:
            self.assertEqual(observer.observe(store,self.pdf,"test-job-private",0),result)
            self.pdf.write_bytes(fixture.pdf([("changed",None)]))
            with self.assertRaises(observer.Refused):
                observer.observe(store,self.pdf,"test-job-private",0)
        finally:
            store.close()

    def test_outage_retry_exact_payload_and_ack(self):
        sink=Sink([(503,b"{}")])
        self.addCleanup(sink.close)
        store=self.store()
        try:
            observer.observe(store,self.pdf,"test-job-private",0)
            self.assertEqual(store.flush(sink.port)["pending"],5)
            self.assertEqual(len(sink.bodies),1)
            self.assertEqual(store.flush(sink.port)["pending"],5)
            self.assertEqual(len(sink.bodies),1)
        finally:
            store.close()
        time.sleep(1.1)
        store=self.store()
        try:
            result=store.flush(sink.port)
            self.assertEqual(result["acked"],5)
            self.assertEqual(result["pending"],0)
            self.assertEqual(sink.bodies[0],sink.bodies[1])
            self.assertLess(result["first_alert_collector_ack_ms"],60000)
            observer.observe(store,self.pdf,"test-job-private",sink.port)
            self.assertEqual(len(sink.bodies),6)
            self.check_privacy(store)
        finally:
            store.close()

    def test_partial_success_not_retried_or_claimed(self):
        sink=Sink([(200,json.dumps({"partialSuccess":{"rejectedDataPoints":"1","errorMessage":fixture.CANARY}}).encode())])
        self.addCleanup(sink.close)
        store=self.store()
        try:
            observer.observe(store,self.pdf,"test-job-private",0)
            r=store.flush(sink.port)
            self.assertEqual((r["acked"],r["rejected"],r["pending"]),(4,1,0))
            store.flush(sink.port)
            self.assertEqual(len(sink.bodies),5)
            self.check_privacy(store)
        finally:
            store.close()

    def test_bounded_outbox_and_resumed_job(self):
        sink=Sink([])
        self.addCleanup(sink.close)
        store=self.store()
        try:
            with patch.object(observer,"MAX_PENDING",1):
                with self.assertRaises(observer.Refused):
                    observer.observe(store,self.pdf,"test-job-private",0)
                self.assertEqual(store.status()["pages"],1)
                store.flush(sink.port)
                r=observer.observe(store,self.pdf,"test-job-private",sink.port)
                self.assertEqual((r["pages"],r["acked"],r["estimated_cost_micros"]),(5,5,550))
        finally:
            store.close()

    def test_bad_source_and_single_writer(self):
        store=self.store()
        try:
            with self.assertRaises(OSError):
                self.store()
            self.pdf.write_bytes(b"not a PDF")
            with self.assertRaises(observer.Refused):
                observer.observe(store,self.pdf,"test-job-private",0)
            self.assertEqual(store.status()["pages"],0)
        finally:
            store.close()


if __name__=="__main__":
    unittest.main()
