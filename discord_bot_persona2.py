from __future__ import annotations
import hashlib
import io
import json
import os
from pathlib import Path
from typing import Any, Dict, List
import discord
from discord import app_commands
from discord.ext import commands
from dotenv import load_dotenv
from myrxa_rejx6 import LocalUser, encrypt_message, decrypt_message, decrypt_message_trace, canonical_json

load_dotenv()

DATA_DIR = Path("discord_bot_p2_data")
USERS_DIR = DATA_DIR / "users"
PACKETS_DIR = DATA_DIR / "packets"
TOKEN = os.getenv("DISCORD_TOKEN", "").strip()
GUILD_ID_RAW = os.getenv("DISCORD_GUILD_ID", "").strip()
GUILD_ID = int(GUILD_ID_RAW) if GUILD_ID_RAW.isdigit() else None
PERSONA2_NAME = "Persona2_REJ_Bot"

intents = discord.Intents.default()
bot = commands.Bot(command_prefix="!", intents=intents)

def ensure_dirs() -> None:
    USERS_DIR.mkdir(parents=True, exist_ok=True)
    PACKETS_DIR.mkdir(parents=True, exist_ok=True)

def username_from_discord(user_id: int) -> str:
    return f"Persona1_discord_{user_id}"

def user_path(username: str) -> Path:
    return USERS_DIR / f"{username}.json"

def packet_path(packet_id: str) -> Path:
    return PACKETS_DIR / f"{packet_id}.json"

def is_user_registered(user_id: int) -> bool:
    return user_path(username_from_discord(user_id)).exists()

def load_persona1(user_id: int) -> LocalUser:
    return LocalUser.load(USERS_DIR, username_from_discord(user_id))

def create_persona1(member: discord.abc.User, replace: bool = False) -> LocalUser:
    ensure_dirs()
    username = username_from_discord(member.id)
    if user_path(username).exists() and not replace:
        return LocalUser.load(USERS_DIR, username)
    user = LocalUser.create(username)
    user.save(USERS_DIR)
    meta = {"discord_id": member.id, "discord_name": str(member), "display_name": getattr(member, "display_name", str(member))}
    (USERS_DIR / f"{username}.meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    return user

def load_or_create_persona2() -> LocalUser:
    ensure_dirs()
    if user_path(PERSONA2_NAME).exists():
        return LocalUser.load(USERS_DIR, PERSONA2_NAME)
    user = LocalUser.create(PERSONA2_NAME)
    user.save(USERS_DIR)
    return user

def packet_id(packet: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(packet)).hexdigest()[:16]

def save_packet(packet: Dict[str, Any]) -> str:
    pid = packet_id(packet)
    packet_path(pid).write_text(json.dumps(packet, indent=2, ensure_ascii=False), encoding="utf-8")
    return pid

def packet_as_file(pid: str, packet: Dict[str, Any]) -> discord.File:
    data = json.dumps(packet, indent=2, ensure_ascii=False).encode("utf-8")
    return discord.File(fp=io.BytesIO(data), filename=f"MYRXA_REJ6_PACKET_{pid}.json")

def visible_packet_summary(pid: str, packet: Dict[str, Any], plaintext: str) -> str:
    header = packet["header"]
    data = {
        "paquete_id": pid,
        "algoritmo": header["algorithm"],
        "emisor": header["sender"],
        "receptor": header["receiver"],
        "numero_mensaje": header["message_number"],
        "session_id": header["session_id"],
        "version": header.get("version"),
        "cifrado_cascada": header.get("cipher_stack", "IDEA-TCTR+AES-CTR"),
        "nonce_idea": header["nonce_b64"],
        "nonce_aes": header.get("aes_nonce_b64"),
        "texto_cifrado_final": packet["ciphertext_b64"],
        "hmac_inicio": packet["tag_b64"][:44],
        "firma_inicio": packet["signature_b64"][:44],
        "mensaje_descifrado_por_persona2_bot": plaintext
    }
    text = json.dumps(data, indent=2, ensure_ascii=False)
    if len(text) > 1800:
        text = text[:1800] + "\n..."
    return text

async def reply_private(interaction: discord.Interaction, content: str) -> None:
    await interaction.response.send_message(content, ephemeral=False)

@bot.event
async def on_ready() -> None:
    ensure_dirs()
    load_or_create_persona2()
    if GUILD_ID is not None:
        guild = discord.Object(id=GUILD_ID)
        bot.tree.copy_global_to(guild=guild)
        await bot.tree.sync(guild=guild)
    else:
        await bot.tree.sync()
    print(f"MYRXA-REJX6 Persona 2 Bot activo como {bot.user}")


@bot.tree.command(name="rej_crear", description="Crea tu identidad Persona 1 para probar MYRXA-REJX6.")
@app_commands.describe(reemplazar="Reemplaza tus claves anteriores.")
async def rej_crear(interaction: discord.Interaction, reemplazar: bool = False) -> None:
    existed = is_user_registered(interaction.user.id)
    user = create_persona1(interaction.user, replace=reemplazar)
    persona2 = load_or_create_persona2()
    estado = "reemplazada" if existed and reemplazar else "creada" if not existed else "ya existía"
    await reply_private(interaction, f"Identidad de Persona 1 {estado}.\nTu ID interno: `{user.username}`\nPersona 2 simulada: `{persona2.username}`")

@bot.tree.command(name="rej_estado", description="Muestra el estado de Persona 1 y Persona 2 simulada.")
async def rej_estado(interaction: discord.Interaction) -> None:
    persona2 = load_or_create_persona2()
    p2_bundle = persona2.public_bundle()
    if not is_user_registered(interaction.user.id):
        await reply_private(interaction, f"No tienes identidad Persona 1. Usa `/rej_crear`.\nPersona 2 simulada activa: `{persona2.username}`")
        return
    persona1 = load_persona1(interaction.user.id)
    p1_bundle = persona1.public_bundle()
    await reply_private(interaction, f"Persona 1 registrada: `{persona1.username}`\nHuella Persona 1: `{p1_bundle['ik_fingerprint']}`\nPersona 2 simulada: `{persona2.username}`\nHuella Persona 2: `{p2_bundle['ik_fingerprint']}`")

@bot.tree.command(name="rej_enviar_p2", description="Cifra un mensaje como Persona 1 y el bot lo descifra como Persona 2.")
@app_commands.describe(mensaje="Mensaje que Persona 1 enviará cifrado a la Persona 2 simulada.")
async def rej_enviar_p2(interaction: discord.Interaction, mensaje: str) -> None:
    if not is_user_registered(interaction.user.id):
        await reply_private(interaction, "Primero usa `/rej_crear`.")
        return
    persona1 = load_persona1(interaction.user.id)
    persona2 = load_or_create_persona2()
    packet = encrypt_message(persona1, persona2.public_bundle(), mensaje)
    persona1.save(USERS_DIR)
    pid = save_packet(packet)
    plaintext = decrypt_message_trace(persona2, persona1.public_bundle(), packet, marcar_visto=False)['mensaje_final']
    persona2.save(USERS_DIR)
    summary = visible_packet_summary(pid, packet, plaintext)
    await interaction.response.send_message(f"Prueba completa MYRXA-REJX6 con Persona 2 simulada.\n```json\n{summary}\n```", ephemeral=False, file=packet_as_file(pid, packet))

@bot.tree.command(name="rej_ver_paquete", description="Muestra un paquete cifrado guardado por ID.")
@app_commands.describe(paquete_id="ID del paquete generado por /rej_enviar_p2.")
async def rej_ver_paquete(interaction: discord.Interaction, paquete_id: str) -> None:
    path = packet_path(paquete_id)
    if not path.exists():
        await reply_private(interaction, "No existe ese paquete.")
        return
    packet = json.loads(path.read_text(encoding="utf-8"))
    header = packet["header"]
    data = {
        "paquete_id": paquete_id,
        "algoritmo": header["algorithm"],
        "emisor": header["sender"],
        "receptor": header["receiver"],
        "version": header.get("version"),
        "cifrado_cascada": header.get("cipher_stack", "IDEA-TCTR+AES-CTR"),
        "texto_cifrado_final": packet["ciphertext_b64"],
        "hmac_inicio": packet["tag_b64"][:44],
        "firma_inicio": packet["signature_b64"][:44]
    }
    await interaction.response.send_message("Paquete cifrado guardado:", ephemeral=False, file=packet_as_file(paquete_id, packet))
    try:
        await interaction.followup.send("Resumen visible:\n```json\n" + json.dumps(data, indent=2, ensure_ascii=False, ephemeral=False) + "\n```")
    except Exception:
        pass

@bot.tree.command(name="rej_proceso_descifrado", description="Muestra el proceso de descifrado de un paquete MYRXA-REJX6.")
@app_commands.describe(paquete_id="ID del paquete generado por /rej_enviar_p2.")
async def rej_proceso_descifrado(interaction: discord.Interaction, paquete_id: str) -> None:
    if not is_user_registered(interaction.user.id):
        await reply_private(interaction, "Primero usa `/rej_crear`.")
        return
    path = packet_path(paquete_id)
    if not path.exists():
        await reply_private(interaction, "No existe ese paquete.")
        return
    try:
        persona1 = load_persona1(interaction.user.id)
        persona2 = load_or_create_persona2()
        packet = json.loads(path.read_text(encoding="utf-8"))
        trace = decrypt_message_trace(persona2, persona1.public_bundle(), packet, marcar_visto=False)
        resumen = []
        resumen.append(f"Proceso de descifrado MYRXA-REJX6")
        resumen.append(f"Paquete: {paquete_id}")
        resumen.append(f"Cascada: {trace['cifrado_cascada']}")
        for paso in trace["pasos"]:
            resumen.append(f"\n{paso['paso']}. {paso['nombre']}")
            resumen.append(f"Descripción: {paso['resultado']}")

            if "algoritmo" in paso:
                resumen.append(f"Algoritmo usado: {paso['algoritmo']}")

            if "algoritmos" in paso:
                resumen.append("Algoritmos usados: " + ", ".join(paso["algoritmos"]))

            if "entrada_base64" in paso:
                resumen.append(f"Entrada Base64: {paso['entrada_base64']}")

            if "entrada_hex" in paso:
                resumen.append(f"Entrada convertida a HEX: {paso['entrada_hex']}")

            if "nonce_aes_base64" in paso:
                resumen.append(f"Nonce AES: {paso['nonce_aes_base64']}")

            if "salida_intermedia_base64" in paso:
                resumen.append(f"Salida intermedia Base64: {paso['salida_intermedia_base64']}")

            if "salida_intermedia_hex" in paso:
                resumen.append(f"Salida intermedia HEX: {paso['salida_intermedia_hex']}")

            if "entrada_intermedia_base64" in paso:
                resumen.append(f"Entrada intermedia IDEA Base64: {paso['entrada_intermedia_base64']}")

            if "entrada_intermedia_hex" in paso:
                resumen.append(f"Entrada intermedia IDEA HEX: {paso['entrada_intermedia_hex']}")

            if "nonce_idea_base64" in paso:
                resumen.append(f"Nonce IDEA: {paso['nonce_idea_base64']}")

            if "salida_texto_plano" in paso:
                resumen.append(f"Mensaje recuperado: {paso['salida_texto_plano']}")

            if "salida_texto_plano_hex" in paso:
                resumen.append(f"Mensaje recuperado en HEX: {paso['salida_texto_plano_hex']}")

            if "k_idea_fp" in paso:
                resumen.append(f"Huella K_IDEA: {paso['k_idea_fp']}")

            if "k_aes_fp" in paso:
                resumen.append(f"Huella K_AES: {paso['k_aes_fp']}")

            if "k_mac_fp" in paso:
                resumen.append(f"Huella K_MAC: {paso['k_mac_fp']}")

            if "hmac_fp" in paso:
                resumen.append(f"Huella HMAC calculada: {paso['hmac_fp']}")

            if "firma_fp" in paso:
                resumen.append(f"Huella firma digital: {paso['firma_fp']}")

        resumen.append(f"Mensaje final: {trace['mensaje_final']}")
        texto = "\n".join(resumen)
        trace_file = discord.File(fp=io.BytesIO(json.dumps(trace, indent=2, ensure_ascii=False).encode("utf-8")), filename=f"PROCESO_DESCIFRADO_MYRXA_REJX6_{paquete_id}.json")
        def dividir_texto(texto: str, limite: int = 1700) -> list[str]:
            partes = []
            actual = ""

            for linea in texto.split("\n"):
                if len(actual) + len(linea) + 1 > limite:
                    partes.append(actual)
                    actual = linea
                else:
                    actual += "\n" + linea if actual else linea

            if actual:
                partes.append(actual)

            return partes


        partes = dividir_texto(texto)

        await interaction.response.send_message(
            "```text\n" + partes[0] + "\n```",
            ephemeral=False,
            file=trace_file
        )

        for parte in partes[1:]:
            await interaction.followup.send(
                "```text\n" + parte + "\n```",
                ephemeral=False
            )
    except Exception as exc:
        await reply_private(interaction, f"Error al mostrar proceso: {exc}")

@bot.tree.command(name="rej_reset_p2", description="Reinicia la Persona 2 simulada y borra sus claves anteriores.")
async def rej_reset_p2(interaction: discord.Interaction) -> None:
    ensure_dirs()
    path = user_path(PERSONA2_NAME)
    if path.exists():
        path.unlink()
    user = load_or_create_persona2()
    bundle = user.public_bundle()
    await reply_private(interaction, f"Persona 2 simulada reiniciada.\nID: `{user.username}`\nHuella: `{bundle['ik_fingerprint']}`")

if not TOKEN:
    raise SystemExit("Falta DISCORD_TOKEN en el archivo .env.")

bot.run(TOKEN)
