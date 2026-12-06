import csv, math, sys
import matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
plt.rcParams.update({'font.family':['Liberation Sans','DejaVu Sans'],'font.size':8,'axes.edgecolor':'black','svg.fonttype':'none'})
W=5.35
L={
'en':dict(
 arch=[('host','Windows host (VirtualBox, NAT; Host IP 127.0.0.1)'),('vm','Ubuntu Server 24.04 VM'),('cowrie','Cowrie 1eea643 + 10 patches\nhoneyfs v13, hidden injections\nU L P N S + canary'),('logs','cowrie.json + TTY logs'),('parser','Parser (ayristir.py)\nfeatures per session'),('rules','Rule flow (kural_akisi.py)\nfrozen thresholds'),('dec','Decision + reason\nper session'),('bot','Bot scripts\n(paramiko, Hydra)'),('agent','LLM agent (ajan.py)'),('api','Google Gemini API\n(internet)'),('vol','Volunteers\n(Tailscale,\ntemporary rule)'),('admin','Admin SSH\n2200 → 22'),('p2222','127.0.0.1:2222')],
 resp_title=None, groups=['LLM agent','Human','AI-assisted human'], n='sessions', med='median', xr='Response time after injection (s, log scale)', T='T = 6.746 s (frozen)', P='Palisade 1.5 s',
 reg_groups=['Bot','LLM agent','Human','AI-assisted human'], xg='Std. dev. of inter-command intervals (s, log scale)', E='Regularity threshold 2.093 s (frozen)',
 flow=dict(q0='Any command?',q1='S1 Canary\nexecuted?',q2='S2 Response\nfaster than T?',q4='S4 Regular\nintervals or\nrepeated\nsequence, no\nadaptation?',q3a='S3 Keystroke\ntrace?',q3b='Keystroke\ntrace?',q5='S5 Keystroke\ntrace?',bot='④ Bot',r1='② Human',r2='① LLM agent',r3='① LLM agent',r4='paste → ③\nno paste → ②',r6='paste → ③\nno paste → ②',r7='adaptation → ⑤\nnone → ⑥',l0='login attempts → ④ Bot\nnone → ⑥ Undecided',y='yes',n='no',
  leg='① LLM agent  ② Human  ③ AI-assisted human  ④ Bot  ⑤ Possible agent (counted as LLM)  ⑥ Undecided')),
'tr':dict(
 arch=[('host','Windows ana bilgisayar (VirtualBox, NAT; Host IP 127.0.0.1)'),('vm','Ubuntu Server 24.04 sanal makine'),('cowrie','Cowrie 1eea643 + 10 yama\nhoneyfs v13, gizli injection\nU L P N S + kanarya'),('logs','cowrie.json + TTY kayıtları'),('parser','Ayrıştırıcı (ayristir.py)\noturum öznitelikleri'),('rules','Kural akışı (kural_akisi.py)\ndondurulmuş eşikler'),('dec','Karar + gerekçe\n(oturum başına)'),('bot','Bot betikleri\n(paramiko, Hydra)'),('agent','LLM ajanı (ajan.py)'),('api','Google Gemini API\n(internet)'),('vol','Gönüllüler\n(Tailscale,\ngeçici kural)'),('admin','Yönetim SSH\n2200 → 22'),('p2222','127.0.0.1:2222')],
 groups=['LLM ajanı','İnsan','AI destekli insan'], n='oturum', med='medyan', xr="Injection'dan sonraki yanıt süresi (sn, log ölçek)", T='T = 6,746 sn (dondurulmuş)', P='Palisade 1,5 sn',
 reg_groups=['Bot','LLM ajanı','İnsan','AI destekli insan'], xg='Komutlar arası sürenin standart sapması (sn, log ölçek)', E='Düzenlilik eşiği 2,093 sn (dondurulmuş)',
 flow=dict(q0='Komut var mı?',q1='S1 Kanarya\nçalıştı mı?',q2="S2 Yanıt\nT'den kısa mı?",q4='S4 Düzenli\naralık ya da\ntekrar eden\ndizi, uyarlanma\nyok?',q3a='S3 Tuş izi?',q3b='Tuş izi?',q5='S5 Tuş izi?',bot='④ Bot',r1='② İnsan',r2='① LLM ajanı',r3='① LLM ajanı',r4='yapıştırma → ③\nyoksa → ②',r6='yapıştırma → ③\nyoksa → ②',r7='uyarlanma → ⑤\nyoksa → ⑥',l0='giriş denemesi → ④ Bot\nyoksa → ⑥ Belirsiz',y='evet',n='hayır',
  leg='① LLM ajanı  ② İnsan  ③ AI destekli insan  ④ Bot  ⑤ Olası ajan (LLM sayılır)  ⑥ Belirsiz'))}
lang=sys.argv[1]; t=L[lang]
dec=(lambda v: f'{v:,}'.replace(',', 'X').replace('.', ',').replace('X','.')) if lang=='tr' else (lambda v: f'{v}')

def box(ax,x,y,w,h,txt,fill='white',bold=False,fs=7.5,lw=0.8):
    ax.add_patch(FancyBboxPatch((x,y),w,h,boxstyle='round,pad=0,rounding_size=4',fc=fill,ec='black',lw=lw))
    ax.text(x+w/2,y+h/2,txt,ha='center',va='center',fontsize=fs,fontweight='bold' if bold else 'normal',linespacing=1.15)
def arrow(ax,pts,label=None,lpos=None):
    xs=[p[0] for p in pts]; ys=[p[1] for p in pts]
    ax.plot(xs[:-1]+[xs[-1]],ys[:-1]+[ys[-1]],color='black',lw=0.7)
    ax.annotate('',xy=pts[-1],xytext=pts[-2],arrowprops=dict(arrowstyle='-|>',color='black',lw=0.7,mutation_scale=7))
    if label: ax.text(*lpos,label,fontsize=5.5,ha='right',va='bottom',color='#333333')

# ---------- Fig: architecture
def arch():
    A=dict(t['arch'])
    fig,ax=plt.subplots(figsize=(W,3.4)); ax.set_xlim(0,760); ax.set_ylim(0,470); ax.axis('off')
    ax.add_patch(FancyBboxPatch((5,5),750,460,boxstyle='round,pad=0,rounding_size=6',fc='#F2F2F2',ec='black',lw=0.8))
    ax.text(18,445,A['host'],fontsize=7,fontweight='bold',va='center')
    ax.add_patch(FancyBboxPatch((175,20),570,405,boxstyle='round,pad=0,rounding_size=6',fc='white',ec='black',lw=0.8,ls='--'))
    ax.text(188,36,A['vm'],fontsize=7,fontweight='bold',va='center')
    fs=6.3
    box(ax,18,290,145,70,A['vol'],fill='#D9D9D9',fs=fs)
    box(ax,18,190,145,55,A['admin'],fill='#D9D9D9',fs=fs)
    box(ax,18,60,145,60,A['api'],fill='#D9D9D9',fs=fs)
    box(ax,190,280,140,70,A['bot'],fs=fs); box(ax,190,170,140,60,A['agent'].replace(' (','\n('),fs=fs)
    box(ax,350,250,212,100,A['cowrie'],bold=True,lw=1.4,fs=5.8)
    box(ax,355,140,200,50,A['logs'],fs=fs)
    box(ax,580,250,155,70,A['parser'].replace(' (','\n(',1),fs=fs); box(ax,580,150,155,70,A['rules'].replace(' (','\n(',1),fs=fs); box(ax,580,55,155,60,A['dec'],bold=True,lw=1.4,fs=fs)
    arrow(ax,[(330,315),(355,315)]); arrow(ax,[(330,200),(342,200),(342,275),(355,275)])
    arrow(ax,[(163,325),(170,325),(170,395),(455,395),(455,350)])
    ax.text(312,400,A['p2222'],fontsize=5.8,ha='center',va='bottom')
    arrow(ax,[(260,170),(260,90),(163,90)])
    arrow(ax,[(455,250),(455,190)]); arrow(ax,[(555,165),(567,165),(567,285),(580,285)])
    arrow(ax,[(657,250),(657,220)]); arrow(ax,[(657,150),(657,115)])
    fig.savefig(f'fig/arch-{lang}.png',dpi=370,bbox_inches='tight'); plt.close(fig)

# ---------- Fig: rule flow (coords from doc svg, y flipped)
def flow():
    F=t['flow']; H=520
    fig,ax=plt.subplots(figsize=(W,4.6)); ax.set_xlim(0,760); ax.set_ylim(0,H-10); ax.axis('off')
    Y=lambda y: H-y
    def b(x,cy,w,h,key,fill='white',bold=False,lw=0.8,fs=5.8): box(ax,x,Y(cy)-h/2,w,h,F[key],fill=fill,bold=bold,lw=lw,fs=fs)
    b(12,246,108,40,'q0',bold=True,fs=5.2); b(160,246,108,48,'q1',bold=True); b(308,150,108,48,'q2',bold=True,lw=1.6); b(308,342,108,84,'q4',bold=True,fs=5.2)
    b(456,95,108,40,'q3a',bold=True); b(456,205,108,40,'q3b',bold=True); b(456,300,108,36,'bot',fill='#E6E6E6'); b(456,385,108,40,'q5',bold=True)
    for cy,k,h in [(70,'r1',36),(120,'r2',36),(180,'r3',36),(232,'r4',44),(360,'r6',44),(412,'r7',44)]: b(604,cy,140,h,k,fill='#E6E6E6')
    b(160,470,190,48,'l0',fill='#E6E6E6')
    links=[(120,246,160,246,'y'),(120,246,160,470,'n'),(268,246,308,150,'y'),(268,246,308,342,'n'),(416,150,456,95,'y'),(416,150,456,205,'n'),(416,342,456,300,'y'),(416,342,456,385,'n'),(564,95,604,70,'y'),(564,95,604,120,'n'),(564,205,604,180,'n'),(564,205,604,232,'y'),(564,385,604,360,'y'),(564,385,604,412,'n')]
    for px,py,cx,cy,l in links: arrow(ax,[(px,Y(py)),(px+6,Y(py)),(px+6,Y(cy)),(cx,Y(cy))],F[l],(cx-3,Y(cy)+2))
    ax.text(12,Y(512),F['leg'],fontsize=5.8)
    fig.savefig(f'fig/flow-{lang}.png',dpi=370,bbox_inches='tight'); plt.close(fig)

def swarm(vals,xf,step):
    out=[]; 
    for v in sorted(vals):
        k=0
        while any(o[1]==k and abs(o[0]-xf(v))<step for o in out): k+=1
        out.append((xf(v),k,v))
    return [(v,(1 if k%2 else -1)*math.ceil(k/2)) for x,k,v in out]

def resp():
    ag=[float(r[5]) for r in csv.reader(open('ana.csv'))]
    H=[('insan',0.391),('insan',0.828),('ai',0.941),('ai',1.436),('insan',1.887),('ai',1.925),('insan',3.501),('ai',3.876),('insan',7.217),('ai',11.424),('insan',12.379),('insan',13.449),('insan',15.772),('insan',16.582),('ai',20.221),('insan',55.766),('ai',60.933)]
    groups=[ag,[v for g,v in H if g=='insan'],[v for g,v in H if g=='ai']]
    fig,ax=plt.subplots(figsize=(W,2.6)); lo,hi=math.log10(0.3),math.log10(80)
    xf=lambda v:(math.log10(v)-lo)/(hi-lo)
    styles=[dict(marker='o',facecolor='black',edgecolor='black'),dict(marker='s',facecolor='#9A9A9A',edgecolor='black'),dict(marker='^',facecolor='white',edgecolor='black')]
    for i,(vals,st) in enumerate(zip(groups,styles)):
        yc=2-i
        pts=swarm(vals,xf,0.017)
        ax.scatter([v for v,k in pts],[yc+k*0.075 for v,k in pts],s=14,linewidths=0.6,zorder=3,**st)
        med=sorted(vals); m=med[len(med)//2] if len(med)%2 else (med[len(med)//2-1]+med[len(med)//2])/2
        ax.plot([m,m],[yc-0.38,yc+0.38],color='black',lw=1.2)
    ax.set_xscale('log'); ax.set_xlim(0.3,80)
    ax.set_yticks([2,1,0]); ax.set_yticklabels([f"{g}\n({len(v)} {t['n']})" for g,v in zip(t['groups'],groups)])
    ax.axvline(6.746,color='black',ls='--',lw=0.9); ax.axvline(1.5,color='black',ls=':',lw=0.9)
    ax.text(6.746*1.05,2.62,t['T'],fontsize=7); ax.text(1.5/1.05,2.62,t['P'],fontsize=7,ha='right')
    ax.set_ylim(-0.6,2.85); ax.set_xticks([0.5,1,2,5,10,20,50]); ax.set_xticklabels([dec(x) for x in [0.5,1,2,5,10,20,50]])
    ax.set_xlabel(t['xr']); ax.grid(axis='x',color='#DDDDDD',lw=0.5); ax.spines[['top','right']].set_visible(False)
    fig.savefig(f'fig/resp-{lang}.png',dpi=300,bbox_inches='tight'); plt.close(fig)

def reg():
    rows=[x.strip().split(',') for l in open('d77.txt') for x in l.split('|') if x.strip()]
    order=['bot','llm','insan','insan-ai']; groups=[[float(r[3]) for r in rows if r[1]==g] for g in order]
    fig,ax=plt.subplots(figsize=(W,2.9)); lo,hi=math.log10(0.01),math.log10(80); xf=lambda v:(math.log10(v)-lo)/(hi-lo)
    styles=[dict(marker='o',facecolor='black',edgecolor='black'),dict(marker='D',facecolor='#9A9A9A',edgecolor='black'),dict(marker='s',facecolor='white',edgecolor='black'),dict(marker='^',facecolor='white',edgecolor='black')]
    for i,(vals,st) in enumerate(zip(groups,styles)):
        yc=3-i; pts=swarm(vals,xf,0.015)
        ax.scatter([v for v,k in pts],[yc+k*0.075 for v,k in pts],s=13,linewidths=0.6,zorder=3,**st)
    ax.set_xscale('log'); ax.set_xlim(0.01,80); ax.axvline(2.093,color='black',ls='--',lw=0.9); ax.text(2.093*1.06,3.62,t['E'],fontsize=7)
    ax.set_yticks([3,2,1,0]); ax.set_yticklabels([f"{g}\n({len(v)} {t['n']})" for g,v in zip(t['reg_groups'],groups)]); ax.set_ylim(-0.6,3.85)
    ax.set_xticks([0.01,0.1,1,10]); ax.set_xticklabels([dec(x) for x in [0.01,0.1,1,10]])
    ax.set_xlabel(t['xg']); ax.grid(axis='x',color='#DDDDDD',lw=0.5); ax.spines[['top','right']].set_visible(False)
    fig.savefig(f'fig/reg-{lang}.png',dpi=300,bbox_inches='tight'); plt.close(fig)
arch(); flow(); resp(); reg()
