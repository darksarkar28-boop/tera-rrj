import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import numpy as np
import onnx
from onnx import TensorProto, helper

CLI = Path(__file__).with_name("tile_inference.py")


def model_fixture(bad_score=False):
    nodes = [
        helper.make_node(
            "ReduceMean", ["tile"], ["ink" if bad_score else "score"],
            axes=[1, 2, 3], keepdims=0,
        ),
    ]
    initializers = []
    if bad_score:
        initializers.append(helper.make_tensor("bias", TensorProto.FLOAT, [], [2.0]))
        nodes.append(helper.make_node("Add", ["ink", "bias"], ["score"]))
    graph = helper.make_graph(
        nodes, "synthetic-ink-density",
        [helper.make_tensor_value_info("tile", TensorProto.FLOAT, ["N", 1, 64, 64])],
        [helper.make_tensor_value_info("score", TensorProto.FLOAT, ["N"])],
        initializer=initializers,
    )
    fixture = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 13)], ir_version=9)
    onnx.checker.check_model(fixture)
    return fixture.SerializeToString()


class TileInferenceTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        root = Path(workspace.name)
        self.model = root / "fixture.onnx"
        self.page = root / "fixture.gray"
        self.model.write_bytes(model_fixture())
        raster = np.full((80, 96), 255, dtype=np.uint8)
        raster[:64, :64] = 0
        raster[64:, 64:] = 0
        self.page.write_bytes(raster.tobytes())

    def invoke(self, limit=65536, pin=None):
        return subprocess.run([
            sys.executable, str(CLI), "--model", str(self.model),
            "--model-sha256", pin if pin is not None else hashlib.sha256(self.model.read_bytes()).hexdigest(),
            "--width", "96", "--height", "80", "--batch-bytes", str(limit), str(self.page),
        ], capture_output=True, check=False, timeout=15, env={**os.environ, "OPENBLAS_NUM_THREADS": "1"})

    def test_actual_cpu_inference_is_identical_across_batch_budgets(self):
        many = self.invoke()
        one = self.invoke(limit=16384)
        self.assertEqual(many.returncode, 0, many.stderr)
        self.assertEqual(one.returncode, 0, one.stderr)
        fused, serial = json.loads(many.stdout), json.loads(one.stdout)
        self.assertEqual(fused["engine"], "onnx-cpu")
        self.assertEqual((fused["batches"], serial["batches"]), (1, 4))
        self.assertEqual(fused["tiles"], serial["tiles"])
        self.assertEqual([tile["score"] for tile in fused["tiles"]], [1.0, 0.0, 0.0, 0.125])
        self.assertEqual(fused["tiles"][-1]["bounds_px"], [64, 64, 96, 80])

    def test_unapproved_model_and_malformed_raster_fail_closed(self):
        for result in [self.invoke(pin="0" * 64), self.invoke(limit=16383)]:
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"")
        self.page.write_bytes(b"short")
        result = self.invoke()
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"byte length", result.stderr)

    def test_out_of_range_model_scores_do_not_emit_partial_results(self):
        self.model.write_bytes(model_fixture(bad_score=True))
        result = self.invoke()
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"invalid tile scores", result.stderr)


if __name__ == "__main__":
    unittest.main()
