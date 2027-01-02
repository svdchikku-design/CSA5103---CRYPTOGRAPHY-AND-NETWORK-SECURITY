import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

log = Log("Task01")
# name, type, threat, vulnerability, likelihood, impact
A = [("Modify prescription/dosage","Active","Insider or interceptor","No integrity check",4,5),
     ("Masquerade as a doctor","Active","Impostor","No authentication",4,5),
     ("Replay of an old order","Active","Interceptor","No timestamp/sequence no.",3,4),
     ("Insider copying / key theft","Passive, enables active","Clinic insider","One shared long-lived key",4,4),
     ("Eavesdropping","Passive","Network observer","Weak cipher on public link",4,3),
     ("Denial of service on records","Active","External attacker","Single central server",2,5),
     ("Traffic analysis","Passive","Network observer","Visible size and timing",3,2)]
A.sort(key=lambda a: (-a[4]*a[5], -a[5]))
rows = [[i+1,a[0],a[1],a[2],a[3],a[4],a[5],a[4]*a[5]] for i,a in enumerate(A)]
for r in rows: log(" | ".join(map(str,r)))
table_img("Task01","risk_table.png","Risk register (likelihood x impact)",["Rank","Attack","Type","Threat","Vulnerability","L","I","Risk"],rows,[.05,.22,.16,.17,.23,.04,.04,.05])
fig, ax = plt.subplots(figsize=(7,5.5))
import numpy as np
ax.imshow(np.outer(range(1,6),range(1,6)), cmap="RdYlGn_r", origin="lower", extent=(.5,5.5,.5,5.5), alpha=.6)
pts = {}
for i,a in enumerate(A): pts.setdefault((a[4],a[5]),[]).append(str(i+1))
for (l,i),n in pts.items(): ax.text(i,l,",".join(n),ha="center",va="center",fontsize=13,fontweight="bold",bbox=dict(boxstyle="circle",fc="white"))
ax.set_xlabel("Impact (patient safety included)"); ax.set_ylabel("Likelihood"); ax.set_title("Risk heat map (numbers = rank)")
save(fig,"Task01","risk_heatmap.png")
