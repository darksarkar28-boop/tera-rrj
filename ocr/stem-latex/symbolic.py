#!/usr/bin/env python3
"""Bounded, non-evaluating polynomial LaTeX subset with exact SymPy checks."""
import argparse
import json
import math
import re
import sys
import sympy as sp

MAX_BYTES = 4096
MAX_TOKENS = 128
MAX_DEPTH = 16
MAX_DEGREE = 12
MAX_TERMS = 128
MAX_BITS = 512
MAX_VARS = 4
TOKEN = re.compile(r"\\(?:frac|sqrt|cdot|times|left|right)(?![A-Za-z])|[0-9]+(?:\.[0-9]+)?|[a-zA-Z]|[+*/^=(){}-]|[ \t\r\n]+")
NUMBER = re.compile(r"[0-9]+(?:\.[0-9]+)?\Z")
VARIABLE = re.compile(r"[a-zA-Z]\Z")


def tokenize(source):
    if not isinstance(source,str) or not 1<=len(source.encode())<=MAX_BYTES:
        raise ValueError("unsupported formula size")
    pos=0
    tokens=[]
    while pos<len(source):
        m=TOKEN.match(source,pos)
        if m is None:
            raise ValueError("unsupported token")
        pos=m.end()
        if not m[0].isspace():
            tokens.append(m[0])
            if len(tokens)>MAX_TOKENS:
                raise ValueError("formula token limit")
    if not tokens:
        raise ValueError("empty formula")
    # Restrict sized delimiters to paired parentheses. Keep the TeX
    # structure check separate from polynomial parsing.
    stack=[]
    for i,t in enumerate(tokens):
        if t in (r"\left",r"\right") and (i+1==len(tokens) or tokens[i+1]!=("(" if t==r"\left" else ")")):
            raise ValueError("unsupported delimiter")
        if t=="(":
            stack.append(i>0 and tokens[i-1]==r"\left")
        elif t==")":
            if not stack or stack.pop()!=(i>0 and tokens[i-1]==r"\right"):
                raise ValueError("mismatched sized delimiter")
    if stack:
        raise ValueError("unclosed delimiter")
    return [t for t in tokens if t not in (r"\left",r"\right")]


def checked(poly):
    if poly.total_degree()>MAX_DEGREE or len(poly.terms())>MAX_TERMS:
        raise ValueError("polynomial complexity exceeds limits")
    if any(max(abs(int(c.p)).bit_length(),int(c.q).bit_length())>MAX_BITS for c in poly.coeffs()):
        raise ValueError("coefficient complexity exceeds limits")
    return poly


def multiply(a,b):
    if a.total_degree()+b.total_degree()>MAX_DEGREE or len(a.terms())*len(b.terms())>4096:
        raise ValueError("product complexity exceeds limits")
    return checked(a*b)


class Parser:
    def __init__(self,tokens,gens):
        self.tokens=tokens
        self.pos=0
        self.gens=gens
        self.vars={str(s):s for s in gens}
        self.depth=0

    def peek(self):
        return self.tokens[self.pos] if self.pos<len(self.tokens) else ""

    def take(self,expected=None):
        t=self.peek()
        if not t or expected is not None and t!=expected:
            raise ValueError("unexpected formula token")
        self.pos+=1
        return t

    def const(self,value):
        return checked(sp.Poly(value,*self.gens,domain=sp.QQ))

    def group(self,opener):
        self.take(opener)
        result=self.expr()
        self.take("}" if opener=="{" else ")")
        return result

    def expr(self):
        self.depth+=1
        if self.depth>MAX_DEPTH:
            raise ValueError("formula nesting limit")
        a=self.term()
        while self.peek() in ("+","-"):
            op=self.take()
            b=self.term()
            a=checked(a+b if op=="+" else a-b)
        self.depth-=1
        return a

    def term(self):
        a=self.unary()
        while True:
            t=self.peek()
            if t in ("*",r"\cdot",r"\times","/"):
                op=self.take()
                b=self.unary()
                if op=="/":
                    a=self.divide(a,b)
                    following=self.peek()
                    if following and (VARIABLE.fullmatch(following) or following in ("(", "{",r"\frac",r"\sqrt")):
                        raise ValueError("ambiguous implicit multiplication after division")
                else:
                    a=multiply(a,b)
            elif t and (VARIABLE.fullmatch(t) or t in ("(", "{",r"\frac",r"\sqrt")):
                a=multiply(a,self.unary())
            else:
                return a

    def divide(self,a,b):
        if b.total_degree()!=0 or b.is_zero:
            raise ValueError("only nonzero constant denominators supported")
        return checked(a.mul_ground(1/b.LC()))

    def unary(self):
        sign=1
        count=0
        while self.peek() in ("+","-"):
            sign *= -1 if self.take()=="-" else 1
            count+=1
            if count>MAX_DEPTH:
                raise ValueError("unary limit")
        a=self.power()
        return -a if sign<0 else a

    def power(self):
        a=self.atom()
        if self.peek()=="^":
            self.take("^")
            grouped=self.peek()=="{"
            if grouped:self.take("{")
            t=self.take()
            if not re.fullmatch(r"[0-8]",t):
                raise ValueError("unsupported exponent")
            n=int(t)
            if grouped:self.take("}")
            if n==0 and a.is_zero:
                raise ValueError("indeterminate power")
            out=self.const(1)
            for _ in range(n):
                out=multiply(out,a)
            a=out
        return a

    def atom(self):
        t=self.peek()
        if t in ("(", "{"):
            return self.group(t)
        t=self.take()
        if t==r"\frac":
            return self.divide(self.group("{"),self.group("{"))
        if t==r"\sqrt":
            a=self.group("{")
            if a.total_degree()!=0 or a.LC()<0:
                raise ValueError("only nonnegative constant square roots supported")
            c=a.LC()
            p,q=math.isqrt(int(c.p)),math.isqrt(int(c.q))
            if p*p!=c.p or q*q!=c.q:
                raise ValueError("irrational square root not supported")
            return self.const(sp.Rational(p,q))
        if NUMBER.fullmatch(t) and len(t)<=16:
            return self.const(sp.Rational(t))
        if VARIABLE.fullmatch(t):
            return self.const(self.vars[t])
        raise ValueError("unsupported formula atom")

    def formula(self):
        a=self.expr()
        b=None
        if self.peek()=="=":
            self.take("=")
            b=self.expr()
        if self.peek():
            raise ValueError("trailing formula tokens")
        return a,b


def analyze(source,reference=None):
    main=tokenize(source)
    other=tokenize(reference) if reference is not None else None
    names=sorted({t for t in main+(other or []) if VARIABLE.fullmatch(t)})
    if len(names)>MAX_VARS:
        raise ValueError("too many variables")
    # A dummy generator allows constants while keeping exact QQ polynomial semantics.
    gens=tuple(sp.Symbol(n) for n in names) or (sp.Symbol("_constant"),)
    a,b=Parser(main,gens).formula()
    canonical=sp.latex(a.as_expr()) + (" = "+sp.latex(b.as_expr()) if b is not None else "")
    out={"engine":"sympy_exact_polynomial","canonical_latex":canonical,"variables":names,
         "kind":"equation" if b is not None else "expression",
         "formal_identity":bool(a==b) if b is not None else None,
         "reference_match":None,"scope":"bounded_rational_polynomials",
         "source_accuracy_verified":False}
    if other is not None:
        x,y=Parser(other,gens).formula()
        out["reference_match"]=bool((a==x and b==y) or (b is not None and y is not None and a==y and b==x))
    return out


def strict_object(raw):
    def pairs(items):
        d={}
        for k,v in items:
            if k in d:raise ValueError("duplicate key")
            d[k]=v
        return d
    obj=json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite")))
    if not isinstance(obj,dict) or set(obj)-{"latex","reference"} or "latex" not in obj:
        raise ValueError("invalid formula request")
    if "reference" in obj and not isinstance(obj["reference"],str):
        raise ValueError("invalid reference")
    return obj


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        raw=sys.stdin.buffer.read(2*MAX_BYTES+1025)
        if len(raw)>2*MAX_BYTES+1024:
            raise ValueError("request size exceeded")
        obj=strict_object(raw)
        print(json.dumps(analyze(obj["latex"],obj.get("reference")),allow_nan=False))
        return 0
    except Exception:
        print("Formula is invalid, unsupported, or exceeds symbolic limits.",file=sys.stderr)
        return 2


if __name__=="__main__":
    sys.exit(main())
