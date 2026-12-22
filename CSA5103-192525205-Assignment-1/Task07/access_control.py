"""Task 7: Bell-LaPadula with compartments, declassification and break-glass."""
import os, sys
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(here, '..', 'common'))
os.chdir(here); os.makedirs('outputs', exist_ok=True)
import matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
from common import *

L={'Public':0,'Restricted':1,'Confidential':2,'Secret':3,'Top Secret':4}
def dom(a,b): return L[a[0]]>=L[b[0]] and a[1]>=b[1]
ALL={'GEN','PSY','HIV','LAB','BILL'}
S={'Director':('Top Secret',ALL),'Psychiatrist':('Secret',{'GEN','PSY','LAB'}),'Physician':('Secret',{'GEN','LAB'}),'Nurse':('Confidential',{'GEN','LAB'}),
   'Lab staff':('Confidential',{'LAB'}),'Billing':('Restricted',{'BILL'}),'Patient':('Public',set())}
O={'Psychiatry note':('Secret',{'PSY'}),'HIV result':('Secret',{'HIV','LAB'}),'Prescription':('Confidential',{'GEN'}),'Lab report':('Confidential',{'LAB'}),
   'Invoice':('Restricted',{'BILL'}),'Health leaflet':('Public',set()),'Discharge summary':('Secret',{'GEN'})}
def decide(s,op,o,ctx=None):
    su,ob=S[s],O[o]
    if ctx=='break-glass':
        ok=op=='read' and s in('Physician','Nurse')
        return ok,'Emergency override: read only, time limited, logged, reviewed by Director' if ok else 'Override never allows this'
    if ctx=='declassify':
        return (s=='Director','Trusted subject may lower a label; reason logged' if s=='Director' else 'Only the trusted subject may declassify')
    if op=='read': return (dom(su,ob), 'Subject dominates object' if dom(su,ob) else 'Fails: no read up / compartment missing')
    return (dom(ob,su), 'Object dominates subject' if dom(ob,su) else 'Fails: no write down')
req=[('Director','read','HIV result',None),('Psychiatrist','read','Psychiatry note',None),('Physician','read','Psychiatry note',None),('Physician','read','Prescription',None),
('Nurse','read','Discharge summary',None),('Nurse','read','Lab report',None),('Lab staff','read','Prescription',None),('Lab staff','write','HIV result',None),
('Billing','read','Lab report',None),('Billing','read','Invoice',None),('Physician','write','Health leaflet',None),('Patient','read','Health leaflet',None),
('Patient','write','Prescription',None),('Physician','read','HIV result','break-glass'),('Billing','read','HIV result','break-glass'),
('Director','write','Discharge summary','declassify'),('Nurse','write','Discharge summary','declassify')]
out=[]
for s,op,o,ctx in req:
    ok,why=decide(s,op,o,ctx); out.append([s,op,o,ctx or '-', 'ALLOW' if ok else 'DENY',why])
save_json({'requests':out})
