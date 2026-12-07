# -*- coding: utf-8 -*-
"""Pruebas unitarias para el proyecto Cazador de Contraseñas."""

import unittest
from cazador_contrasenas import (
    Contraseña,
    CofreComun,
    CofreRaro,
    CofreLegendario,
    CofreMaldito,
    JuegoCazador,
    DatoNoNumericoError,
    LongitudInvalidaError,
    ContraseñaInvalidaError,
)


class TestCazadorContrasenas(unittest.TestCase):
    def test_generacion_valida_y_sin_repetidos(self):
        for longitud in (8, 12, 20, 78):
            pwd = Contraseña.generar(longitud)
            self.assertEqual(len(pwd), longitud)
            self.assertEqual(len(set(pwd.valor)), longitud)
            es_valida, errores = Contraseña.validar_estructura(pwd.valor)
            self.assertTrue(es_valida, msg=f"Errores inesperados: {errores}")

    def test_excepcion_longitud_invalida(self):
        with self.assertRaises(LongitudInvalidaError):
            Contraseña.generar(5)
        with self.assertRaises(LongitudInvalidaError):
            Contraseña.generar(79)

    def test_excepcion_contrasena_invalida(self):
        # Sin carácter especial ni mayúscula
        with self.assertRaises(ContraseñaInvalidaError):
            Contraseña("abcdef12")
        # Con caracteres repetidos
        with self.assertRaises(ContraseñaInvalidaError):
            Contraseña("Aa1!Aa1!")

    def test_polimorfismo_y_sobrecarga_cofres(self):
        c1 = CofreComun()
        c2 = CofreRaro()
        c3 = CofreLegendario()
        c4 = CofreMaldito("Falta mayúscula")

        self.assertEqual(c1.puntos, 10)
        self.assertEqual(c2.puntos, 25)
        self.assertEqual(c3.puntos, 50)
        self.assertEqual(c4.puntos, -20)
        self.assertEqual(c1 + c2 + c3 + c4, 65)
        self.assertIn("Común", c1.abrir())
        self.assertIn("Maldito", c4.abrir())

    def test_aleatoriedad_sin_orden_predecible(self):
        primeros_caracteres = {Contraseña.generar(12).valor[0] for _ in range(30)}
        self.assertGreater(len(primeros_caracteres), 5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
