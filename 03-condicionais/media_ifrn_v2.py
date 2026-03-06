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
    nf = int(input ("Nota da prova final: "))
    
    mfd_altern1 = round((md + nf)/2) 
    mfd_altern2 = round((nf*2 + n2*3)/5)
    mfd_altern3 = round((n1*2 + nf*3)/5)

    mfd = mfd_altern1
    if mfd_altern2 > mfd: 
        mfd = mfd_altern2
    if mfd_altern3 > mfd: 
        mfd = mfd_altern3
    
    print (f"A media após prova final {mfd}!")
    if mfd >= 60:
        print ("Aluno APROVADO.")
    else:
        print ("Aluno REPROVADO.")
else:
    print ("Aluno REPROVADO.")
