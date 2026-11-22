# RPG1.md

Es un juego de RPG Maker MZ. Para ganar podemos actualizar la variable `$gamePlayer` para mover al jugador al otro lado del río y revisar el cofre:
<img width="1356" height="638" alt="2026-11-22-121939_1356x638_scrot" src="https://github.com/user-attachments/assets/60531472-e0d0-4603-86ee-eeb718bbf1e9" />

Otra forma es revisar los eventos del mapa actual a través de la variable `gameMap`:
<img width="1353" height="629" alt="s2" src="https://github.com/user-attachments/assets/d07cd16c-fc0d-4a0b-a611-429a663a0757" />

Hay una condición antes de guardar la flag en esa variable, si hookeamos `setValue` observamos que al interactuar con la casilla del cofre este valor previamente se hace mayor que 6 y cumple la condición:
<img width="1362" height="632" alt="s3" src="https://github.com/user-attachments/assets/955589db-b6bc-4004-a800-bc9368ff7c04" />

`FLAG{I_am_a_RPG_Mast3R_}`
