'''
Este programa calcula a nota de um aluno no IFRN
ao final do 2o bimestre e exibe a sua situação.
Ele foi feito por Galileu Batista em mar/2026.
'''

n1 = int(input ("Nota do primeiro bimestre: "))
n2 = int(input ("Nota do segundo bimestre: "))

md = round((n1*2 + n2*3)/5)
print (f"A media da disciplina foi {md}!")

if md >= 60:
    print ("Aluno APROVADO")
elif md >= 20:
    nf_falta1 = 120 - md
    nf_falta2 = round((300 - n2*3)/2)
    nf_falta3 = round((300 - n1*2)/3)

    nf = nf_falta1
    if nf > nf_falta2: 
        nf = nf_falta2
    if nf > nf_falta3: 
        nf = nf_falta3
        
    print ("Aluno em PROVA FINAL. Falta {nf} para aprovação.")
else:
    print ("Aluno REPROVADO.")
