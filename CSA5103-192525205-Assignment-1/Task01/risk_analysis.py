"""Task 1: Threats, attacks and risk ranking."""
import os, sys
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(here, '..', 'common'))
os.chdir(here); os.makedirs('outputs', exist_ok=True)
import matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
from common import *

# name, type, vulnerability, likelihood(1-5), privacy impact, patient-safety impact, reason
rows=[('Modification of prescriptions/lab values','Active','Classical ciphers give no integrity check',4,3,5,'Ciphertext can be altered unnoticed; a wrong dose can harm'),
('Eavesdropping on records','Passive','Public network and weak reused keys',5,4,2,'Traffic is easy to capture and classical ciphers can be broken'),
('Masquerade as a doctor','Active','Shared keys, no authentication',3,4,5,'Anyone holding the key can issue orders'),
('Replay of old orders','Active','No sequence numbers or timestamps',3,1,4,'A valid old order can be sent again'),
('Denial of service on records system','Active','Single central hospital',3,1,4,'Clinics lose access to records during care'),
('Traffic analysis','Passive','Message size and timing are visible',4,2,1,'Reveals which clinic consults which specialist')]
T=[dict(attack=a,type=t,vulnerability=v,L=l,I=max(p,s),safety=s,risk=l*max(p,s),reason=why) for a,t,v,l,p,s,why in rows]
T.sort(key=lambda x:(-x['risk'],-x['safety']))
save_json({'risks':T})
