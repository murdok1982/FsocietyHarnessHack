"""Capa de presentación visual ("hacker terminal") para el ecosistema redteam.

Puramente cosmética: se suscribe al mismo EventBus que usan los agentes y
renderiza animaciones ANSI (glitch, typewriter, spinners) según la fase y
el tipo de evento. No contiene lógica de negocio ni afecta al resultado de
ninguna misión — si se desactiva (REDTEAM_NO_ANIMATION=1 o salida no-tty),
todo lo demás sigue funcionando exactamente igual.

No reproduce ningún asset real de ninguna serie (ni la máscara de fsociety
ni la imagen de ningún actor/personaje): es una estética abstracta de
"encapuchado en terminal verde", genérica del género hacker.
"""
