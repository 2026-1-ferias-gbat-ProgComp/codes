# Este programa gera o valor final a partir de
# uma parcela inicial e aportes mensais corrigidos.
# Ele foi feito por Galileu Batista em fev/2026.

print ("Programa para cálculo de valor final com aportes")

c = float(input("Capital: "))
d = float(input("Aportes mensais: "))
i = float(input("Taxa de juros mensal: "))
n = float(input("Número de meses: "))

p = 1 + i/100
saldo = c*p**n + d*(p**n - p)/(i/100)

print ("O valor final é: ", saldo)