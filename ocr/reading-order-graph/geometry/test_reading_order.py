import copy
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import fixture
import reading_order as r
from evaluate import pairwise


class TestReadingOrder(unittest.TestCase):
    def real(self,data,expected,direction="auto"):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"page.pdf"
            path.write_bytes(data)
            p=subprocess.run([sys.executable,str(Path(r.__file__)) ,str(path),"--direction",direction],
                             stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=20)
            import json
            result=json.loads(p.stdout)
            self.assertEqual(set(x.name for x in Path(folder).iterdir()),{"page.pdf"})
        self.assertEqual(result["status"],"ordered_geometric")
        self.assertFalse(result["accuracy_measured"])
        self.assertEqual(result["source_sha256"],r.digest(data))
        copy_result=copy.deepcopy(result);digest=copy_result.pop("graph_sha256")
        self.assertEqual(digest,r.digest(r.canon(copy_result)))
        ids=[n["id"] for n in result["nodes"]]
        position={x:i for i,x in enumerate(ids)}
        for i,node in enumerate(result["nodes"]):
            self.assertEqual(node["order_index"],i)
            self.assertTrue(all(0<=x<=1 for x in node["bbox"]))
            self.assertTrue(node["words"])
        for edge in result["edges"]:
            self.assertLess(position[edge["from"]],position[edge["to"]])
        actual=[n["text"] for n in result["nodes"]]
        correct,total=pairwise(expected,actual)
        self.assertEqual(correct,total,(actual,expected))
        return result,correct,total

    def test_independent_real_pdf_layout_accuracy(self):
        total=correct=0
        for generator in [fixture.spanning,fixture.three_columns,fixture.hebrew,fixture.aside_caption,fixture.nested]:
            with self.subTest(layout=generator.__name__):
                data,expected=generator()
                result,c,n=self.real(data,expected)
                correct+=c;total+=n
                if generator==fixture.hebrew:self.assertEqual(result["direction"],"rtl")
                if generator==fixture.aside_caption:
                    self.assertEqual(sum(e["kind"]=="textual_anchor" for e in result["edges"]),2)
                    self.assertGreater(len(result["edges"]),len(result["nodes"])-1)
                if generator==fixture.spanning:self.assertTrue(any(e["kind"]=="spanning_band_precedence" for e in result["edges"]))
        self.assertGreater(correct/total,.98)
        print(f"Independent synthetic PDF pairwise order: {correct}/{total} = {correct/total:.6f}",flush=True)

    def test_ambiguity_no_partial_order(self):
        for data in [
            fixture.make([(30,700,"Left row only",12),(330,700,"Right row only",12)]),
            fixture.make([(30,700,"Caption: orphan",12),(30,600,"Later line",12)]),
            fixture.make([(30,700,"Same overlap",12),(35,700,"Second overlap",12)]),
            fixture.make([]),
            fixture.make([(30,700,"Rotated text",12)],rotation=90)]:
            result=r.parse_pdf(data,1,"auto")
            self.assertEqual(result["status"],"needs_review",result)
            self.assertEqual(result["nodes"],[])
            self.assertEqual(result["edges"],[])

    def test_invalid_source_page_geometry_and_excess(self):
        with self.assertRaises(r.Refused):r.parse_pdf(fixture.spanning()[0],2,"auto")
        with self.assertRaises(r.Refused):r.read_pdf("/dev/null")
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"bad.pdf";p.write_bytes(b"not pdf")
            with self.assertRaises(r.Refused):r.read_pdf(p)
            p.write_bytes(fixture.spanning()[0]);link=Path(d)/"link";link.symlink_to(p)
            with self.assertRaises(OSError):r.read_pdf(link)
        bad=b'<html><page width="100" height="100"><line><word xMin="-1" yMin="1" xMax="30" yMax="12">x</word></line></page></html>'
        with self.assertRaises(r.Refused):r.parse_xhtml(bad,"auto")
        many=b'<html><page width="100" height="100"><line>'+b'<word xMin="1" yMin="1" xMax="30" yMax="12">x</word>'*257+b'</line></page></html>'
        with self.assertRaises(r.Refused):r.parse_xhtml(many,"auto")
        with self.assertRaises(r.Refused):r.parse_xhtml(b'<!DOCTYPE html [<!ENTITY x "bad">]><html/>',"auto")

    def test_dag_cycle_and_independent_evaluator(self):
        a=r.Line("a",(1,1,2,2),"A",())
        b=r.Line("b",(1,3,2,4),"B",())
        with self.assertRaises(r.Refused):r.toposort([a,b],[("a","b","test"),("b","a","test")],["a","b"])
        self.assertEqual(pairwise(["a","b","c"],["a","c","b"]),(2,3))
        self.assertEqual(pairwise(["a","b","c"],["a","c"]),(0,3))

    def test_deterministic_content_stream_order(self):
        data,expected=fixture.three_columns()
        first=r.parse_pdf(data,1,"auto");second=r.parse_pdf(data,1,"auto")
        self.assertEqual(first,second)
        self.assertEqual([x["text"] for x in first["nodes"]],expected)


if __name__=="__main__":
    unittest.main()
