# -*- coding: utf-8 -*-
"""
Juego Interactivo: Cazador de Contraseñas
=========================================
Aplicación desarrollada en Python 3 bajo Programación Orientada a Objetos (POO)
con generación aleatoria segura, validación estricta, excepciones
personalizadas e interfaz gráfica en Tkinter.
"""

from __future__ import annotations

import math
import secrets
import string
import sys
import tkinter as tk
from abc import ABC, abstractmethod
from datetime import datetime
from tkinter import messagebox, ttk
from typing import Dict, List, Optional, Tuple


# =============================================================================
# 1. EXCEPCIONES PERSONALIZADAS
# =============================================================================

class ErrorCazador(Exception):
    """Excepción base para todos los errores de dominio del juego."""


class DatoNoNumericoError(ErrorCazador):
    """Se lanza cuando el usuario ingresa un valor no numérico esperado."""

    def __init__(self, entrada: str) -> None:
        self.entrada = entrada
        super().__init__(
            f"Entrada inválida '{entrada}': se esperaba un número entero."
        )


class LongitudInvalidaError(ErrorCazador):
    """Se lanza cuando la longitud está fuera del rango permitido [8, max]."""

    def __init__(self, longitud: int, minimo: int = 8, maximo: int = 78) -> None:
        self.longitud = longitud
        self.minimo = minimo
        self.maximo = maximo
        super().__init__(
            f"Longitud inválida ({longitud}): debe estar entre {minimo} y "
            f"{maximo} caracteres para evitar repeticiones."
        )


class ContraseñaInvalidaError(ErrorCazador):
    """Se lanza cuando una contraseña incumple los requisitos de seguridad."""

    def __init__(self, motivos: List[str]) -> None:
        self.motivos = motivos
        detalle = "; ".join(motivos)
        super().__init__(f"Contraseña inválida: {detalle}")


# =============================================================================
# 2. CLASE CONTRASEÑA (Abstracción, Encapsulamiento y Sobrecarga)
# =============================================================================

class Contraseña:
    """
    Representa una contraseña del Cazador, encapsulando su generación
    aleatoria segura, validación estricta y cálculo de entropía.
    """

    LONGITUD_MINIMA: int = 8
    MAYUSCULAS: str = string.ascii_uppercase
    MINUSCULAS: str = string.ascii_lowercase
    NUMEROS: str = string.digits
    ESPECIALES: str = "¿¡?=)(/¨*+-%&$#!"
    ALFABETO_COMPLETO: str = MAYUSCULAS + MINUSCULAS + NUMEROS + ESPECIALES
    LONGITUD_MAXIMA: int = len(set(ALFABETO_COMPLETO))

    def __init__(self, valor: str) -> None:
        """Inicializa y valida estrictamente una contraseña."""
        self.__valor: str = ""
        self.valor = valor

    @property
    def valor(self) -> str:
        """Retorna el texto de la contraseña (encapsulamiento)."""
        return self.__valor

    @valor.setter
    def valor(self, nuevo_valor: str) -> None:
        """Asigna la contraseña únicamente si supera la validación estricta."""
        es_valida, errores = self.validar_estructura(nuevo_valor)
        if not es_valida:
            raise ContraseñaInvalidaError(errores)
        self.__valor = nuevo_valor

    @property
    def longitud(self) -> int:
        """Longitud actual de la contraseña."""
        return len(self.__valor)

    @property
    def entropia_bits(self) -> float:
        """Calcula la entropía aproximada en bits: L * log2(|alfabeto|)."""
        return round(self.longitud * math.log2(self.LONGITUD_MAXIMA), 2)

    @classmethod
    def validar_longitud(cls, longitud: int) -> None:
        """Verifica que la longitud se encuentre en el rango válido."""
        if longitud < cls.LONGITUD_MINIMA or longitud > cls.LONGITUD_MAXIMA:
            raise LongitudInvalidaError(
                longitud, cls.LONGITUD_MINIMA, cls.LONGITUD_MAXIMA
            )

    @classmethod
    def validar_estructura(cls, cadena: str) -> Tuple[bool, List[str]]:
        """Evalúa todas las reglas obligatorias sobre una cadena candidata."""
        errores: List[str] = []

        if len(cadena) < cls.LONGITUD_MINIMA:
            errores.append(
                f"debe tener al menos {cls.LONGITUD_MINIMA} caracteres "
                f"(actual: {len(cadena)})"
            )
        if not any(c in cls.MAYUSCULAS for c in cadena):
            errores.append("falta al menos una letra mayúscula (A-Z)")
        if not any(c in cls.MINUSCULAS for c in cadena):
            errores.append("falta al menos una letra minúscula (a-z)")
        if not any(c in cls.NUMEROS for c in cadena):
            errores.append("falta al menos un número (0-9)")
        if not any(c in cls.ESPECIALES for c in cadena):
            errores.append(
                f"falta al menos un carácter especial de [{cls.ESPECIALES}]"
            )
        if len(set(cadena)) != len(cadena):
            errores.append("contiene caracteres repetidos")

        return (len(errores) == 0, errores)

    @classmethod
    def generar(cls, longitud: int = LONGITUD_MINIMA) -> "Contraseña":
        """
        Genera una contraseña completamente aleatoria sin caracteres repetidos
        y sin orden predecible usando el módulo criptográfico `secrets`.
        """
        cls.validar_longitud(longitud)
        rng = secrets.SystemRandom()

        obligatorios = [
            secrets.choice(cls.MAYUSCULAS),
            secrets.choice(cls.MINUSCULAS),
            secrets.choice(cls.NUMEROS),
            secrets.choice(cls.ESPECIALES),
        ]

        disponibles = [c for c in cls.ALFABETO_COMPLETO if c not in obligatorios]
        restantes = rng.sample(disponibles, longitud - len(obligatorios))

        caracteres = obligatorios + restantes
        rng.shuffle(caracteres)
        return cls("".join(caracteres))

    def __str__(self) -> str:
        return self.__valor

    def __repr__(self) -> str:
        return f"Contraseña(longitud={self.longitud}, entropia={self.entropia_bits} bits)"

    def __len__(self) -> int:
        return self.longitud

    def __eq__(self, otro: object) -> bool:
        if isinstance(otro, Contraseña):
            return self.__valor == otro.__valor
        return False


# =============================================================================
# 3. JERARQUÍA DE COFRES (Herencia, Polimorfismo y Sobrecarga)
# =============================================================================

class Cofre(ABC):
    """Clase base abstracta que representa un cofre del tesoro o maldición."""

    def __init__(self, nombre: str, puntos: int, rareza: str) -> None:
        self._nombre = nombre
        self._puntos = puntos
        self._rareza = rareza

    @property
    def nombre(self) -> str:
        return self._nombre

    @property
    def puntos(self) -> int:
        return self._puntos

    @property
    def rareza(self) -> str:
        return self._rareza

    @abstractmethod
    def abrir(self) -> str:
        """Método polimórfico que describe el efecto al abrir el cofre."""

    def __add__(self, otro: object) -> int:
        if isinstance(otro, Cofre):
            return self._puntos + otro._puntos
        if isinstance(otro, int):
            return self._puntos + otro
        return NotImplemented

    def __radd__(self, otro: object) -> int:
        if isinstance(otro, int):
            return otro + self._puntos
        return NotImplemented

    def __str__(self) -> str:
        signo = "+" if self._puntos >= 0 else ""
        return f"Cofre {self._nombre} ({signo}{self._puntos} pts)"


class CofreComun(Cofre):
    """Cofre básico obtenido con una contraseña válida."""

    def __init__(self) -> None:
        super().__init__(nombre="Común", puntos=10, rareza="Estándar")

    def abrir(self) -> str:
        return "¡Has abierto un Cofre Común! Obtienes +10 puntos."


class CofreRaro(Cofre):
    """Cofre intermedio con mayor recompensa."""

    def __init__(self) -> None:
        super().__init__(nombre="Raro", puntos=25, rareza="Poco frecuente")

    def abrir(self) -> str:
        return "¡Excelente! Has abierto un Cofre Raro. Obtienes +25 puntos."


class CofreLegendario(Cofre):
    """Cofre de máximo valor para contraseñas de alta calidad."""

    def __init__(self) -> None:
        super().__init__(nombre="Legendario", puntos=50, rareza="Épico")

    def abrir(self) -> str:
        return "¡ASOMBROSO! Has desbloqueado un Cofre Legendario. ¡+50 puntos!"


class CofreMaldito(Cofre):
    """Cofre de penalización cuando la contraseña incumple los requisitos."""

    def __init__(self, motivo: str = "Contraseña inválida") -> None:
        super().__init__(nombre="Maldito", puntos=-20, rareza="Penalización")
        self.motivo = motivo

    def abrir(self) -> str:
        return f"¡TRAMPA! Cofre Maldito (-20 puntos). Motivo: {self.motivo}"


# =============================================================================
# 4. CLASE JUEGOCAZADOR (Lógica del juego, puntaje y manejo de excepciones)
# =============================================================================

class JuegoCazador:
    """
    Administra el puntaje, el historial de rondas, la selección polimórfica
    de cofres y el manejo de excepciones personalizadas.
    """

    def __init__(self, nombre_jugador: str = "Cazador") -> None:
        self.nombre_jugador: str = nombre_jugador.strip() or "Cazador"
        self.puntaje: int = 0
        self.rondas_jugadas: int = 0
        self.racha_actual: int = 0
        self.mejor_racha: int = 0
        self.historial: List[Dict[str, object]] = []
        self.conteo_cofres: Dict[str, int] = {
            "Común": 0,
            "Raro": 0,
            "Legendario": 0,
            "Maldito": 0,
        }

    @staticmethod
    def parsear_longitud(entrada: str) -> int:
        """Convierte una cadena a entero o lanza DatoNoNumericoError."""
        texto = entrada.strip()
        try:
            return int(texto)
        except ValueError as exc:
            raise DatoNoNumericoError(texto) from exc

    @staticmethod
    def seleccionar_cofre_valido(contrasena: Contraseña) -> Cofre:
        """Selecciona aleatoriamente un cofre positivo según la longitud."""
        rng = secrets.SystemRandom()
        tirada = rng.random()
        bono_longitud = min((contrasena.longitud - 8) * 0.015, 0.20)

        if tirada < 0.15 + bono_longitud:
            return CofreLegendario()
        if tirada < 0.45 + bono_longitud:
            return CofreRaro()
        return CofreComun()

    def procesar_ronda_automatica(self, entrada_longitud: str) -> Tuple[str, Cofre, float]:
        """Ejecuta una ronda automática retornando (contraseña, cofre, entropía)."""
        try:
            longitud = self.parsear_longitud(entrada_longitud)
            contrasena = Contraseña.generar(longitud)
            cofre = self.seleccionar_cofre_valido(contrasena)
            self._aplicar_resultado(contrasena.valor, cofre, contrasena.entropia_bits)
            return contrasena.valor, cofre, contrasena.entropia_bits
        except DatoNoNumericoError:
            raise
        except LongitudInvalidaError as err:
            cofre_maldito = CofreMaldito(str(err))
            self._aplicar_resultado("<longitud inválida>", cofre_maldito, 0.0)
            return "<longitud inválida>", cofre_maldito, 0.0
        except ContraseñaInvalidaError as err:
            cofre_maldito = CofreMaldito(str(err))
            self._aplicar_resultado("<inválida>", cofre_maldito, 0.0)
            return "<inválida>", cofre_maldito, 0.0

    def procesar_ronda_manual(self, candidata: str) -> Tuple[str, Cofre, float]:
        """Valida una contraseña manual; si falla, abre un Cofre Maldito."""
        try:
            contrasena = Contraseña(candidata)
            cofre = self.seleccionar_cofre_valido(contrasena)
            self._aplicar_resultado(contrasena.valor, cofre, contrasena.entropia_bits)
            return contrasena.valor, cofre, contrasena.entropia_bits
        except ContraseñaInvalidaError as err:
            cofre_maldito = CofreMaldito(str(err))
            mostrada = candidata if candidata else "<vacía>"
            self._aplicar_resultado(mostrada, cofre_maldito, 0.0)
            return mostrada, cofre_maldito, 0.0

    def _aplicar_resultado(
        self, cadena_mostrada: str, cofre: Cofre, entropia: float
    ) -> None:
        """Actualiza puntaje, rachas, conteo e historial de rondas."""
        self.rondas_jugadas += 1
        self.puntaje = cofre + self.puntaje
        self.conteo_cofres[cofre.nombre] += 1

        if isinstance(cofre, CofreMaldito):
            self.racha_actual = 0
        else:
            self.racha_actual += 1
            if self.racha_actual > self.mejor_racha:
                self.mejor_racha = self.racha_actual

        self.historial.append(
            {
                "ronda": self.rondas_jugadas,
                "hora": datetime.now().strftime("%H:%M:%S"),
                "contrasena": cadena_mostrada,
                "cofre": cofre.nombre,
                "puntos_cofre": cofre.puntos,
                "puntaje_total": self.puntaje,
                "entropia": entropia,
            }
        )

    def reiniciar(self, nuevo_nombre: Optional[str] = None) -> None:
        """Reinicia estadísticas para una nueva partida."""
        if nuevo_nombre is not None:
            self.nombre_jugador = nuevo_nombre.strip() or "Cazador"
        self.puntaje = 0
        self.rondas_jugadas = 0
        self.racha_actual = 0
        self.mejor_racha = 0
        self.historial.clear()
        for k in self.conteo_cofres:
            self.conteo_cofres[k] = 0

    def iniciar_consola(self) -> None:
        """Modo alternativo en consola de texto."""
        print("=" * 62)
        print("         BIENVENIDO AL JUEGO: CAZADOR DE CONTRASEÑAS")
        print("=" * 62)
        while True:
            print("\n1. Generar contraseña aleatoria  2. Desafío manual  3. Salir")
            op = input("Opción: ").strip()
            if op == "1":
                val = input("Longitud (8-78): ")
                try:
                    pwd, cofre, ent = self.procesar_ronda_automatica(val)
                    print(f"Contraseña: {pwd} | Entropía: {ent} bits")
                    print(cofre.abrir())
                    print(f"Puntaje total: {self.puntaje}")
                except DatoNoNumericoError as err:
                    print(f"[ERROR] {err}")
            elif op == "2":
                cand = input("Contraseña candidata: ")
                pwd, cofre, ent = self.procesar_ronda_manual(cand)
                print(f"Evaluada: {pwd} | {cofre.abrir()}")
                print(f"Puntaje total: {self.puntaje}")
            elif op == "3":
                print(f"Puntaje final: {self.puntaje}")
                break


# =============================================================================
# 5. INTERFAZ GRÁFICA TKINTER (InterfazCazador)
# =============================================================================

class InterfazCazador:
    """Interfaz gráfica clásica en Tkinter (dos columnas, tonos negros y azules)."""

    BG_NEGRO = "#060B14"
    BG_PANEL = "#0D1B2A"
    BG_CAJA = "#08121E"
    AZUL_BORDE = "#1B4965"
    AZUL_BOTON = "#00509D"
    AZUL_CLARO = "#62B6CB"
    TEXTO = "#E0F2FE"

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Cazador de Contraseñas")
        self.root.geometry("820x540")
        self.root.resizable(False, False)
        self.root.configure(bg=self.BG_NEGRO)

        self.juego = JuegoCazador("Thomas Mengual")
        self.ultima_contrasena = ""
        self._construir_ui()

    def _construir_ui(self) -> None:
        # Barra superior simple
        barra = tk.Frame(self.root, bg="#00296B", pady=8, padx=12)
        barra.pack(fill="x")
        tk.Label(
            barra, text="JUEGO: CAZADOR DE CONTRASEÑAS",
            font=("Arial", 13, "bold"), bg="#00296B", fg="white"
        ).pack(side="left")
        tk.Label(
            barra, text="POO Python",
            font=("Arial", 10), bg="#00296B", fg="#BDE0FE"
        ).pack(side="right")

        # Contenedor principal de 2 columnas
        cuerpo = tk.Frame(self.root, bg=self.BG_NEGRO, padx=12, pady=10)
        cuerpo.pack(fill="both", expand=True)

        izq = tk.Frame(cuerpo, bg=self.BG_NEGRO, width=320)
        izq.pack(side="left", fill="y", padx=(0, 10))
        izq.pack_propagate(False)

        der = tk.Frame(cuerpo, bg=self.BG_NEGRO)
        der.pack(side="right", fill="both", expand=True)

        # --- COLUMNA IZQUIERDA: Controles y Marcador ---
        lf_jug = tk.LabelFrame(
            izq, text=" Datos del Jugador ", bg=self.BG_PANEL, fg=self.AZUL_CLARO,
            font=("Arial", 9, "bold"), padx=10, pady=8, relief="groove", bd=2
        )
        lf_jug.pack(fill="x", pady=(0, 8))

        tk.Label(lf_jug, text="Nombre:", bg=self.BG_PANEL, fg=self.TEXTO, font=("Arial", 9)).pack(anchor="w")
        self.entry_jugador = tk.Entry(
            lf_jug, bg=self.BG_CAJA, fg="white", insertbackground="white",
            font=("Arial", 10), relief="sunken", bd=2
        )
        self.entry_jugador.insert(0, self.juego.nombre_jugador)
        self.entry_jugador.pack(fill="x", pady=(2, 4))

        lf_gen = tk.LabelFrame(
            izq, text=" Opciones de Juego ", bg=self.BG_PANEL, fg=self.AZUL_CLARO,
            font=("Arial", 9, "bold"), padx=10, pady=8, relief="groove", bd=2
        )
        lf_gen.pack(fill="x", pady=(0, 8))

        tk.Label(lf_gen, text="Longitud (mín. 8 - máx. 78):", bg=self.BG_PANEL, fg=self.TEXTO, font=("Arial", 9)).pack(anchor="w")
        self.entry_longitud = tk.Spinbox(
            lf_gen, from_=8, to=78, bg=self.BG_CAJA, fg="white",
            buttonbackground=self.AZUL_BOTON, insertbackground="white",
            font=("Consolas", 10), relief="sunken", bd=2
        )
        self.entry_longitud.delete(0, "end")
        self.entry_longitud.insert(0, "12")
        self.entry_longitud.pack(fill="x", pady=(2, 8))

        tk.Button(
            lf_gen, text="Generar Contraseña y Abrir Cofre", command=self._jugar_automatico,
            bg=self.AZUL_BOTON, fg="white", activebackground="#003F88", activeforeground="white",
            font=("Arial", 9, "bold"), pady=5, cursor="hand2"
        ).pack(fill="x", pady=(0, 10))

        tk.Label(lf_gen, text="Probar contraseña manual:", bg=self.BG_PANEL, fg=self.TEXTO, font=("Arial", 9)).pack(anchor="w")
        self.entry_manual = tk.Entry(
            lf_gen, bg=self.BG_CAJA, fg="white", insertbackground="white",
            font=("Consolas", 10), relief="sunken", bd=2
        )
        self.entry_manual.pack(fill="x", pady=(2, 6))

        tk.Button(
            lf_gen, text="Validar Manualmente", command=self._jugar_manual,
            bg="#003566", fg="white", activebackground="#001D3D", activeforeground="white",
            font=("Arial", 9, "bold"), pady=5, cursor="hand2"
        ).pack(fill="x")

        # Marcador clásico
        lf_pts = tk.LabelFrame(
            izq, text=" Marcador Actual ", bg=self.BG_PANEL, fg=self.AZUL_CLARO,
            font=("Arial", 9, "bold"), padx=10, pady=8, relief="groove", bd=2
        )
        lf_pts.pack(fill="both", expand=True)

        self.lbl_puntaje = tk.Label(lf_pts, text="Puntaje: 0 pts", bg=self.BG_PANEL, fg="#4CC9F0", font=("Arial", 12, "bold"), anchor="w")
        self.lbl_puntaje.pack(fill="x", pady=2)
        self.lbl_rondas = tk.Label(lf_pts, text="Rondas jugadas: 0", bg=self.BG_PANEL, fg=self.TEXTO, font=("Arial", 9), anchor="w")
        self.lbl_rondas.pack(fill="x", pady=1)
        self.lbl_racha = tk.Label(lf_pts, text="Racha actual: 0", bg=self.BG_PANEL, fg=self.TEXTO, font=("Arial", 9), anchor="w")
        self.lbl_racha.pack(fill="x", pady=1)
        self.lbl_cofres = tk.Label(lf_pts, text="Común: 0 | Raro: 0 | Leg.: 0 | Mald.: 0", bg=self.BG_PANEL, fg="#90E0EF", font=("Arial", 8), anchor="w")
        self.lbl_cofres.pack(fill="x", pady=(4, 0))

        # --- COLUMNA DERECHA: Resultado del Cofre y Bitácora ---
        lf_res = tk.LabelFrame(
            der, text=" Resultado del Cofre ", bg=self.BG_PANEL, fg=self.AZUL_CLARO,
            font=("Arial", 9, "bold"), padx=12, pady=10, relief="groove", bd=2
        )
        lf_res.pack(fill="x", pady=(0, 8))

        self.lbl_titulo_cofre = tk.Label(
            lf_res, text="Listo para comenzar.", bg=self.BG_PANEL, fg="#4CC9F0",
            font=("Arial", 12, "bold"), anchor="w"
        )
        self.lbl_titulo_cofre.pack(fill="x")

        self.lbl_pwd_generada = tk.Label(
            lf_res, text="Contraseña: ---", bg=self.BG_CAJA, fg="white",
            font=("Consolas", 12, "bold"), anchor="w", padx=8, pady=6, relief="sunken", bd=1
        )
        self.lbl_pwd_generada.pack(fill="x", pady=6)

        self.lbl_detalle_cofre = tk.Label(
            lf_res,
            text="Requisitos: mín. 8 caracteres, mayúscula, minúscula, número, especial (¿¡?=)(/¨*+-%&$#!) y sin repetidos.",
            bg=self.BG_PANEL, fg="#BDE0FE", font=("Arial", 9), anchor="w", wraplength=440, justify="left"
        )
        self.lbl_detalle_cofre.pack(fill="x")

        lf_log = tk.LabelFrame(
            der, text=" Historial de Rondas ", bg=self.BG_PANEL, fg=self.AZUL_CLARO,
            font=("Arial", 9, "bold"), padx=10, pady=8, relief="groove", bd=2
        )
        lf_log.pack(fill="both", expand=True)

        frame_lista = tk.Frame(lf_log, bg=self.BG_CAJA)
        frame_lista.pack(fill="both", expand=True)

        self.lista_historial = tk.Listbox(
            frame_lista, bg=self.BG_CAJA, fg=self.TEXTO,
            selectbackground=self.AZUL_BOTON, font=("Consolas", 9), relief="sunken", bd=2
        )
        self.lista_historial.pack(side="left", fill="both", expand=True)

        scroll = tk.Scrollbar(frame_lista, command=self.lista_historial.yview)
        self.lista_historial.config(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")

        # Botones inferiores
        pie = tk.Frame(lf_log, bg=self.BG_PANEL, pady=6)
        pie.pack(fill="x")
        tk.Button(
            pie, text="Copiar Contraseña", command=self._copiar_contrasena,
            bg="#003566", fg="white", font=("Arial", 9), padx=10, pady=3
        ).pack(side="left")
        tk.Button(
            pie, text="Reiniciar Partida", command=self._reiniciar,
            bg="#1B263B", fg="#90E0EF", font=("Arial", 9), padx=10, pady=3
        ).pack(side="left", padx=8)
        tk.Button(
            pie, text="Salir", command=self.root.destroy,
            bg="#0B132B", fg="#BDE0FE", font=("Arial", 9), padx=12, pady=3
        ).pack(side="right")

    def _actualizar_ui(self, pwd: str, cofre: Cofre, entropia: float) -> None:
        self.ultima_contrasena = pwd if not isinstance(cofre, CofreMaldito) else ""

        self.lbl_puntaje.config(text=f"Puntaje: {self.juego.puntaje} pts")
        self.lbl_rondas.config(text=f"Rondas jugadas: {self.juego.rondas_jugadas}")
        self.lbl_racha.config(text=f"Racha actual: {self.juego.racha_actual}")
        c = self.juego.conteo_cofres
        self.lbl_cofres.config(text=f"Común: {c['Común']} | Raro: {c['Raro']} | Leg.: {c['Legendario']} | Mald.: {c['Maldito']}")

        color_titulo = "#FF6B6B" if isinstance(cofre, CofreMaldito) else "#4CC9F0"
        self.lbl_titulo_cofre.config(text=str(cofre), fg=color_titulo)
        self.lbl_pwd_generada.config(text=f"Contraseña: {pwd}")
        info_ent = f" (Entropía: {entropia} bits)" if entropia > 0 else ""
        self.lbl_detalle_cofre.config(text=f"{cofre.abrir()}{info_ent}")

        ultimo = self.juego.historial[-1]
        signo = "+" if ultimo["puntos_cofre"] >= 0 else ""
        linea = (
            f"Ronda {ultimo['ronda']:02d} [{ultimo['hora']}] | "
            f"{ultimo['cofre']:<10} ({signo}{ultimo['puntos_cofre']} pts) | "
            f"Total: {ultimo['puntaje_total']} | {ultimo['contrasena']}"
        )
        self.lista_historial.insert(0, linea)

    def _jugar_automatico(self) -> None:
        self.juego.nombre_jugador = self.entry_jugador.get().strip() or "Cazador"
        try:
            pwd, cofre, ent = self.juego.procesar_ronda_automatica(self.entry_longitud.get())
            self._actualizar_ui(pwd, cofre, ent)
        except DatoNoNumericoError as err:
            messagebox.showerror("Error de entrada", str(err))

    def _jugar_manual(self) -> None:
        self.juego.nombre_jugador = self.entry_jugador.get().strip() or "Cazador"
        pwd, cofre, ent = self.juego.procesar_ronda_manual(self.entry_manual.get())
        self._actualizar_ui(pwd, cofre, ent)

    def _copiar_contrasena(self) -> None:
        if not self.ultima_contrasena:
            messagebox.showinfo("Copiar", "Primero genera o valida una contraseña válida.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(self.ultima_contrasena)
        messagebox.showinfo("Copiado", "Contraseña copiada al portapapeles.")

    def _reiniciar(self) -> None:
        self.juego.reiniciar(self.entry_jugador.get())
        self.lista_historial.delete(0, "end")
        self.lbl_puntaje.config(text="Puntaje: 0 pts")
        self.lbl_rondas.config(text="Rondas jugadas: 0")
        self.lbl_racha.config(text="Racha actual: 0")
        self.lbl_cofres.config(text="Común: 0 | Raro: 0 | Leg.: 0 | Mald.: 0")
        self.lbl_titulo_cofre.config(text="Partida reiniciada.", fg="#4CC9F0")
        self.lbl_pwd_generada.config(text="Contraseña: ---")
        self.lbl_detalle_cofre.config(text="Ingresa una longitud (8-78) o prueba el desafío manual.")


# Alias sin tilde para compatibilidad con importaciones externas
Contrasena = Contraseña


if __name__ == "__main__":
    if "--consola" in sys.argv:
        nombre = input("Ingrese su nombre de Cazador: ")
        JuegoCazador(nombre_jugador=nombre).iniciar_consola()
    else:
        ventana = tk.Tk()
        app = InterfazCazador(ventana)
        ventana.mainloop()
