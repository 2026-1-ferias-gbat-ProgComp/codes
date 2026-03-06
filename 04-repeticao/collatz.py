for n in range (10, 15):
    n_orig = n
    tam = 1
    print (n, end=" ")
    while n != 1:
        if n%2==0:
            n //= 2
        else:
            n = 3*n + 1
        print (n, end=" ")
        tam += 1
    print ("(",tam,")", sep="")