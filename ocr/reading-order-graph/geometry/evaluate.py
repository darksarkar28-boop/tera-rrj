"""Independent pairwise reading-order evaluation against exact annotated line texts."""
def pairwise(expected,actual):
    if len(expected)<2 or len(set(expected))!=len(expected):
        raise ValueError("invalid reference")
    total=len(expected)*(len(expected)-1)//2
    if len(actual)!=len(expected) or len(set(actual))!=len(actual) or set(actual)!=set(expected):
        return 0,total
    position={value:i for i,value in enumerate(actual)}
    correct=sum(position[a]<position[b] for i,a in enumerate(expected) for b in expected[i+1:])
    return correct,total
