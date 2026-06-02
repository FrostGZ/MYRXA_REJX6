@echo off
python -m pip install -r requirements.txt
copy .env.example .env
echo Edita .env y pega tu DISCORD_TOKEN y DISCORD_GUILD_ID.
pause
