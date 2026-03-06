maior_tam = 0
for n in range (1, 1000000):
    n_orig = n
    tam = 1
    while n != 1:
        if n%2==0:
            n //= 2
        else:
            n = 3*n + 1
        tam += 1
    if tam > maior_tam:
        maior_tam = tam
        n_maior_tam = n_orig
print ("o numero", n_maior_tam, "tem", maior_tam, "elementos na sequencia")
