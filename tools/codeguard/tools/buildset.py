"""Собирает контрольный набор из открытых источников. Выбор случайный, seed=2026."""
import re,random,glob,os,sys,json
ext,out=sys.argv[1],'internal/bench/ext/'
os.makedirs(out,exist_ok=True)
for f in glob.glob(out+'*'): os.remove(f)
R=random.Random(2026); info={}
cls={'g701':'sqli','g702':'cmd','g703':'path','g704':'ssrf','g705':'xss'}
bad,good=[],[]
for g,c in cls.items():
    s=open(f'{ext}/gosec/testutils/{g}_samples.go').read()
    for i,m in enumerate(re.finditer(r'((?:^[ \t]*//[^\n]*\n)*)[ \t]*\{\[\]string\{(.*?)\}, (\d+), gosec\.NewConfig',s,re.S|re.M)):
        note,code,n=m[1],m[2],int(m[3]); parts=code.split('`')[1::2]
        if len(parts)!=1: continue
        # авторы gosec сами пометили эти примеры как уязвимые, но пока не находимые
        lim=re.search(r'limitation|not yet|doesn.t track|not fully|does not yet',note,re.I)
        (bad if n or lim else good).append((c,f'{c}_gosec_{g}_{i}.go.txt',parts[0].lstrip('\n')))
def pick(l,n):
    o=[x for x in l if x[0]!='sqli']; q=[x for x in l if x[0]=='sqli']; R.shuffle(q); r=o+q[:n-len(o)]
    return r
for k,l,n in(('bad',bad,31),('good',good,32)):
    p=pick(l,n); info[f'go_{k}']=[len(l),len(p)]
    for c,f,t in p: open(out+f'{k}_'+f,'w').write(t)
sets=[('Injection/CWE_89','sqli','.'),('Injection/CWE_78','cmd','.'),('Injection/CWE_98','path','.'),('XSS/CWE_79','xss','Use_untrusted_data(-div|-body|_attribute-Double|_attribute-simple)')]
def defect(k,c,f):
    b=open(f,errors='replace').read()
    if k=='bad' and 'VALIDATION-email' in f and 'FILTER_SANITIZE' not in b: return 'не задана $sanitized'
    if k=='good' and 'escapeshellarg' in f and '$tained' in b: return 'опечатка $tained'
    if k=='bad' and '%d' in f: return 'число через %d'
    if k=='bad' and c=='xss' and re.search('white_?list',f): return 'белый список'
defs={}
for d,c,rx in sets:
    for k,kk in(('bad','unsafe'),('good','safe')):
        l=sorted(f for f in glob.glob(f'{ext}/PHP-Vulnerability-test-suite/{d}/{kk}/*.php') if re.search(rx,f))
        ok=[]
        for f in l:
            x=defect(k,c,f)
            if x: defs[x]=defs.get(x,0)+1
            else: ok.append(f)
        for f in R.sample(ok,10):
            t=open(f,errors='replace').read()
            name=os.path.basename(f)[:-4].replace('%','').replace('"','')
            open(out+f'{k}_{c}_sard_{name}.php.txt','w').write(t)
print(info,defs)
