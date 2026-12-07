# Cazador de Contraseñas

Desarrollé este juego interactivo en Python 3 aplicando Programación Orientada a Objetos (POO), validación estricta de contraseñas, aleatoriedad segura y manejo de excepciones personalizadas, con interfaz gráfica en Tkinter y modo consola.

## Qué hace el programa
- Genero contraseñas aleatorias sin orden predecible ni caracteres repetidos con una longitud mínima de 8 caracteres.
- Valido que cada contraseña tenga al menos una mayúscula, una minúscula, un número y un carácter especial de la lista `¿¡?=)(/¨*+-%&$#!`.
- Si la contraseña es válida, abro un cofre aleatorio (`Común +10`, `Raro +25` o `Legendario +50` puntos). Si falla o la longitud es inválida, lanzo una excepción personalizada y abro un `CofreMaldito (-20 puntos)`.

## Estructura del código
- `Contraseña`: genera y valida contraseñas usando `secrets`.
- `Cofre` (`CofreComun`, `CofreRaro`, `CofreLegendario`, `CofreMaldito`): jerarquía con herencia, polimorfismo y sobrecarga.
- `JuegoCazador`: administra el puntaje, rachas, historial y excepciones (`DatoNoNumericoError`, `LongitudInvalidaError`, `ContraseñaInvalidaError`).
- `InterfazCazador`: interfaz gráfica en `tkinter`.

## Cómo ejecutarlo

```bash
python cazador_contrasenas.py
```

Para correrlo en consola o ejecutar las pruebas:

```bash
python cazador_contrasenas.py --consola
python -m unittest test_cazador.py -v
```
