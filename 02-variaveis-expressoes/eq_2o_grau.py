# Este programa calcula as raizes de uma eq do 2o grau.
# Ele foi feito por Galileu Batista em fev/2026.

print ("Programa para calcular  raizes de uma eq. 2o. grau")

# Leitura das entradas
a = float(input("Digite a: "))
b = float(input("Digite b: "))
c = float(input("Digite c: "))

# Processamento: cálculo das raízes
delta = b**2 - 4*a*c
x1 = (-b + delta**0.5)/(2*a)
x2 = (-b - delta**0.5)/(2*a)

# Exibir os resultados
print ("As raizes são:""", x1, x2)