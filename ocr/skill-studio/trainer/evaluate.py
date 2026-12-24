"""Independent exact source-span micro-F1 evaluator. No model or training imports."""
def micro_f1(predictions,references):
    if len(predictions)!=len(references) or not references:
        raise ValueError("invalid evaluation population")
    tp=fp=fn=0
    for predicted,expected in zip(predictions,references):
        if predicted==expected:
            tp+=1
        else:
            fp+=int(predicted is not None)
            fn+=1
    den=2*tp+fp+fn
    return {"tp":tp,"fp":fp,"fn":fn,"f1":2*tp/den if den else 0.0}
