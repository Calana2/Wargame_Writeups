# dubblesort

```
    Arch:       i386-32-little
    RELRO:      Full RELRO
    Stack:      Canary found
    NX:         NX enabled
    PIE:        PIE enabled
    FORTIFY:    Enabled
```

Tenemos la versión de libc pero nos hace falta un `ld` válido. Sacamos la versión de libc y descargamos un paquete .deb de ubuntu que trae el enlazador:
```
$ strings libc_32.so.6|grep GNU
GNU C Library (Ubuntu GLIBC 2.23-0ubuntu5) stable release version 2.23, by Roland McGrath et al.
Compiled by GNU CC version 5.4.0 20160609.
	GNU Libidn by Simon Josefsson

$ wget https://launchpad.net/ubuntu/+archive/primary/+files/libc6_2.23-0ubuntu5_i386.deb
--2026-12-23 22:42:13--  https://launchpad.net/ubuntu/+archive/primary/+files/libc6_2.23-0ubuntu5_i386.deb
Resolviendo launchpad.net (launchpad.net)... 185.125.189.222, 185.125.189.223, 2620:2d:4000:1009::f3, ...
Conectando con launchpad.net (launchpad.net)[185.125.189.222]:443... conectado.
Petición HTTP enviada, esperando respuesta... 303 See Other
Localización: https://launchpadlibrarian.net/293727477/libc6_2.23-0ubuntu5_i386.deb [siguiendo]
--2026-12-23 22:42:16--  https://launchpadlibrarian.net/293727477/libc6_2.23-0ubuntu5_i386.deb
Resolviendo launchpadlibrarian.net (launchpadlibrarian.net)... 185.125.189.228, 185.125.189.229, 2620:2d:4000:1009::3b8, ...
Conectando con launchpadlibrarian.net (launchpadlibrarian.net)[185.125.189.228]:443... conectado.
Petición HTTP enviada, esperando respuesta... 200 OK
Longitud: 2267582 (2,2M) [application/x-debian-package]
Grabando a: «libc6_2.23-0ubuntu5_i386.deb.1»

libc6_2.23-0ubuntu5_i38 100%[============================>]   2,16M  36,0KB/s    en 96s

2026-12-23 22:43:57 (23,0 KB/s) - «libc6_2.23-0ubuntu5_i386.deb.1» guardado [2267582/2267582]

$ dpkg-deb --extract  libc6_2.23-0ubuntu5_i386.deb libc6_2.23-0ubuntu5_i386

$ patchelf --set-rpath libc6_2.23-0ubuntu5_i386/lib/ dubblesort && chmod u+x dubblesort
$ patchelf --replace-needed libc.so.6 ./libc_32.so.6 dubblesort
$ patchelf --set-interpreter libc6_2.23-0ubuntu5_i386/lib/ld-linux.so.2 dubblesort
```

Las direcciones de libc no son idénticas así que la reemplazamos.
```
$ sha1sum libc_32.so.6 libc6_2.23-0ubuntu5_i386/lib/i386-linux-gnu/libc-2.23.so
acd0f91e833f06b2a822be84579f70edf4e80050  libc_32.so.6
03ffe08ba6d5e7f5b1d647f6a14e6837938e3bed  libc6_2.23-0ubuntu5_i386/lib/i386-linux-gnu/libc-2.23.so
$ cp libc_32.so.6 libc6_2.23-0ubuntu5_i386/lib/i386-linux-gnu/libc-2.23.so
```

El programa tiene varios bugs interesantes:
1. El array tiene una capacidad para 8 números pero podemos especificar cualquier tamaño (stack buffer overflow)
2. El array que contiene nombre no es inicializado a bytes nulos. Si se rellena a medias se pueden extraer leaks para calcular la base de libc.
3. `__isoc99_scanf` NO cambia el contenido de una variable si no se introduce un valor válido. Con esto se puede mantener el canario limpio.

Es un `ret2libc`. La dificultad añadida radica en que debemos tener en cuenta el `sort` a la hora de contruir la carga útil y la ROPchain.

El leak es la dirección inicio de la región .bss de libc:

<img width="933" height="578" alt="2026-12-26-083245_933x578_scrot" src="https://github.com/user-attachments/assets/b76488ec-ee6f-4f4d-8b88-fb5e86318c12" />

`FLAG{Dubo_duBo_dub0_s0rttttttt}`
