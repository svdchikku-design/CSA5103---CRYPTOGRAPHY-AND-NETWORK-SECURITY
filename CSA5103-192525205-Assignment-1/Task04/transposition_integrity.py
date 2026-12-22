"""Task 4: Columnar transposition of a lab table and classical checksums."""
import os, sys
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(here, '..', 'common'))
os.chdir(here); os.makedirs('outputs', exist_ok=True)
import matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
from common import *

r=random.Random(4)
tests=['GLUCOSE','UREA','CREATININE','SODIUM','POTASSIUM','HB','WBC','PLATELET','ALT','AST']
rows=[f'{i:02d};P{1000+i};{tests[i%10]};{r.randint(10,499):03d}' for i in range(1,23)]
text='|'.join(rows); KEY='LABRESULT'
c=trans(text,KEY); assert untrans(c,KEY)==text
def show(t): return t.split('|')
# 1) attacker changes one ciphertext character (digit) without the key
target=text.index(rows[6])+len(rows[6])-2   # middle digit of the result in row 7
i=trans(''.join(chr(1000+k) for k in range(len(text))),KEY).index(chr(1000+target)); c1=c[:i]+str((int(c[i])+5)%10)+c[i+1:]
changed=[(a,b) for a,b in zip(rows,show(untrans(c1,KEY))) if a!=b]
# 2) swapped rows before/after encryption
sw=rows[:]; sw[2],sw[9]=sw[9],sw[2]; swapped=untrans(trans('|'.join(sw),KEY),KEY)
def simple(t): return sum(map(ord,t))%97
def weighted(t): return sum((k+1)*ord(ch) for k,ch in enumerate(t))%97
tam=show(untrans(c1,KEY))
res={'rows':len(rows),'sample_rows':rows[:5],'cell_change':changed,'cell_change_raises_error':False,'row_swap_raises_error':False,
 'simple':{'original':simple(text),'row_swap':simple(swapped),'cell_change':simple('|'.join(tam))},
 'weighted':{'original':weighted(text),'row_swap':weighted(swapped),'cell_change':weighted('|'.join(tam))}}
# defeat 1: digit transposition keeps the simple sum (125 -> 521 and similar)
val=rows[0][-3:]; new=val[::-1] if val[::-1]!=val else val[1:]+val[:1]; f=rows[0][:-3]+new
res['defeat_simple']={'before':rows[0],'after':f,'same_checksum':simple(f)==simple(rows[0])}
# defeat 2: search other values with the same weighted row checksum
base=rows[0][:-3]; hits=[f'{v:03d}' for v in range(1000) if weighted(base+f'{v:03d}')==weighted(rows[0]) and f'{v:03d}'!=val]
res['defeat_weighted']={'original_value':val,'forged_values_same_checksum':hits[:8],'count':len(hits)}
res['defeat_recompute']='The algorithm is public and unkeyed, so an attacker who can rewrite the message can rewrite the checksum.'
save_json(res)
