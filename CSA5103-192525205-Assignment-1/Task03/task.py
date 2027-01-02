import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

log = Log("Task03")
L = ["Public","Restricted","Confidential","Secret","Top Secret"]
SUB = {"Director":(4,{"CARD","ONC","BILL","LAB","PSY"}),"Cardiologist":(3,{"CARD"}),"Nurse":(2,{"CARD"}),
       "Lab tech":(2,{"LAB"}),"Billing clerk":(1,{"BILL"}),"Patient":(0,set())}
def dom(a,b): return a[0]>=b[0] and a[1]>=b[1]
def decide(s,op,o):
    if op=="read":
        if dom(s,o): return "ALLOW","level and compartments dominate (ss-property)"
        return "DENY", "no read up" if s[0]<o[0] else "compartment "+",".join(o[1]-s[1])+" not held"
    if dom(o,s): return "ALLOW","object dominates subject (*-property)"
    return "DENY", "no write down" if o[0]<s[0] else "object lacks the subject's compartment"
R = [("Cardiologist","read","Cardiac report",(3,{"CARD"})),("Nurse","read","Allergy record",(3,{"CARD"})),
 ("Billing clerk","read","Invoice",(1,{"BILL"})),("Cardiologist","write","Billing file",(1,{"BILL"})),
 ("Director","read","Lab report",(2,{"LAB"})),("Cardiologist","read","Oncology note",(3,{"ONC"})),
 ("Nurse","write","Cardiac report",(3,{"CARD"})),("Lab tech","read","Cardiac vitals",(2,{"CARD"})),
 ("Patient","read","Released discharge summary",(0,set())),("Patient","read","Clinical notes",(2,{"CARD"})),
 ("Billing clerk","read","Diagnosis sheet",(2,{"CARD"})),("Director","write","Public notice",(0,set()))]
rows=[]
for i,(s,op,n,o) in enumerate(R,1):
    d,why=decide(SUB[s],op,o); rows.append([i,s,op,f"{n} ({L[o[0]]})",d,why])
rows.append([13,"Director (trusted)","declassify","Discharge summary: Confidential to Public","ALLOW","trusted subject, audited, identifiers reviewed"])
rows.append([14,"Nurse","break-glass","Allergy record (Secret), emergency","ALLOW","outside BLP: read-only, 15 min, logged"])
rows.append([15,"Billing clerk","break-glass","Oncology note","DENY","role has no clinical need"])
for r in rows: log(" | ".join(map(str,r)))
col={(i,4):("#d8efd3" if r[4]=="ALLOW" else "#f4b6b6") for i,r in enumerate(rows)}
table_img("Task03","decisions.png","Bell-LaPadula access decisions",["#","Subject","Op","Object","Result","Reason"],rows,[.04,.14,.09,.29,.07,.37],col)
fig,ax=plt.subplots(figsize=(8,5)); ax.axis("off"); ax.set_xlim(0,10); ax.set_ylim(0,5.4); ax.set_title("Lattice levels: read down allowed, write up allowed",fontweight="bold")
who=["Patients","Billing / Front desk","Nurses / Lab staff","Specialist doctors","Medical Director"]
for i in range(5):
    ax.add_patch(plt.Rectangle((2,i),6,.8,fc=plt.cm.Blues(.15+.15*i),ec="k")); ax.text(5,i+.4,f"{L[i]}: {who[i]}",ha="center",va="center")
ax.annotate("",(1,0.2),(1,4.6),arrowprops=dict(arrowstyle="->",color="green",lw=2)); ax.text(.6,2.4,"read down",rotation=90,va="center",color="green")
ax.annotate("",(9,4.6),(9,0.2),arrowprops=dict(arrowstyle="->",color="blue",lw=2)); ax.text(9.4,2.4,"write up",rotation=90,va="center",color="blue")
save(fig,"Task03","lattice.png")
