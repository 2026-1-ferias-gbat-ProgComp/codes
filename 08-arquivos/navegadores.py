fd = open ("try_on-2017-11-13.txt")
fd.readline()

navegadores = set()
for log in fd:
    nav = log.split()[5]
    navegadores.add(nav)
print (navegadores)
fd.close()