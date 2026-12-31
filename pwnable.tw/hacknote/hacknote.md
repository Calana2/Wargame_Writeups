# hacknote

```
    Arch:       i386-32-little
    RELRO:      Partial RELRO
    Stack:      Canary found
    NX:         NX enabled
    PIE:        No PIE (0x8048000)
```

La vulnerabilidad principal es un UAF en las funciones que borran e imprimen el contenido de las notas. 

El programa crea nodos que lucen así: `[puntero_a_función_de_impresión] [puntero de datos]`. Llamaré a este tipo "chunk de control".

La estrategia para explotarlo es la siguiente:
1. Reservamos dos chunks de tamaño de datos N > 8 para evitar tener chunks libres del tamaño de los nodos. Denoto Sx a cada chunk de control y Dx a cada chunk que contiene datos:
```
heap: [S0] [D0] [S1] [D1]
```
2. Liberamos ambos nodos en orden ascendente:
```
heap: [S0 (free) D0 (free) S1 (free) D1 (free)]
smallbin-8: S1 -> S0 -> NULL
smallbin-N: D1 -> D0
```
3. Reservamos un tercer nodo pero de tamaño de datos 8 para rehusar un chunk de control como si fuera de datos y sobreescribirlo. El heap luce así:
```
heap: [S0 ((corrupto - S1 Data)) D0 (free) S1 D1 (free)]
smallbin-8: NULL
smallbin-N: D1 -> D0
```
4. Mantenemos los bytes 0-3 con la dirección de la función para imprimir y sobreescribimos los bytes 4-7 con la entrada en la GOT de alguna función de libc como `puts`. 
5. Usamos la opción de imprimir con índice 0 (S0) para obtener un leak de libc y calcular base.
6. Liberamos S1:
```
heap: [S0 (corrupto - free)] D0 (free) S1 (free) D1 (free)
smallbin-8: S1 -> S0 -> NULL
smallbin-N: D1 -> D0 -> NULL
```
7. Reservamos un cuarto nodo para sobreescribir S0 una vez más:
```
heap: [S0 ((corrupto - S1 Data)) D0 (free) S1 D1 (free)]
smallbin-8: NULL
smallbin-N: D1 -> D0 -> NULL
```
8. Sobreescribimos los bytes 0-3 con la dirección de `system` y los bytes 4-7 con ";sh\x00".
9. Usamos la opción de imprimir con índice 0 para obtener una shell.

`FLAG{Us3_aft3r_fl3333_in_h4ck_not3}`
