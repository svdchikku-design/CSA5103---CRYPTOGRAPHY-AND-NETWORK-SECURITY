import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

log=Log("Task11")
flow("Task11","final_design.png","Recommended classroom design (not for real patient data)",{
"a":(12,75,"Role + compartment\ncheck (BLP)","#cfe0f5"),"b":(40,75,"Remove fixed\nheaders","#d8efd3"),"c":(68,75,"Vigenere\nper-clinic key","#fde7a9"),"d":(88,45,"Columnar\ntransposition","#fde7a9"),
"e":(68,18,"Public network","#eee"),"f":(40,18,"Reverse steps\nat hospital","#fde7a9"),"g":(12,18,"Audit log +\nphone check of doses","#f4b6b6")},[("a","b",""),("b","c",""),("c","d",""),("d","e",""),("e","f",""),("f","g","")],h=4.2)
rows=[["Caesar","4.6","Brute force","Very easy","Reject"],["Monoalphabetic","88.4","Frequency","Easy","Reject"],["Vigenere(8)","37.6","IoC / Kasiski","Easy","Only with transposition"],["Columnar(6)","9.5","720 trials","Easy","Only as second layer"],["Hill 3x3","44.1","Known plaintext","Hard by hand","Reject"],["Vigenere + columnar","not simply additive","Harder, not secure","Moderate","Recommended for the exercise"]]
table_img("Task11","comparison.png","Decision table",["Scheme","Key bits","Best attack here","Use by rural staff","Decision"],rows,[.22,.18,.2,.18,.22])
for r in rows: log(" | ".join(r))
