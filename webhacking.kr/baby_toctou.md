# baby toctou

En las aplicaciones web, las condiciones de carrera de tipo TOCTOU suelen implicar procesos de varios pasos o recursos compartidos a los que acceden múltiples hilos o peticiones. La ausencia de mecanismos como mutexes, spinlocks, operaciones atómicas, canales de comunicación, etc, para manejar el acceso a recursos compartidos provoca que una validación pueda realizarse contra un valor y la acción posterior contra otro distinto. En este ejemplo algo así:
```py
    if (q not in whitelist):  # q='ls' (comando en la whitelist)
        execute(q)            # otro hilo actualizó q y ahora q='cat flag.php'
```

`FLAG{Mama_i_know_how_toctou_works}`
