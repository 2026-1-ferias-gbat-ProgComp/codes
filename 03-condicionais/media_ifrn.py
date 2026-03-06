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
    print ("Aluno em PROVA FINAL.")
else:
    print ("Aluno REPROVADO.")
