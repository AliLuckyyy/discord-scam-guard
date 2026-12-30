"""Example discord.py cog: flag high-risk messages for moderators.

Based on the cog layout of kkrypt0nn/Python-Discord-Bot-Template (MIT).
Set MOD_LOG_CHANNEL_ID and run inside your bot; the detector itself has
no Discord dependency and can be reused for Telegram bots too.
"""
import discord
from discord.ext import commands
from scam_guard import analyse

MOD_LOG_CHANNEL_ID = 0  # replace with your mod-log channel id

class ScamGuard(commands.Cog):
    def __init__(self, bot): self.bot = bot

    @commands.Cog.listener()
    async def on_message(self, message: discord.Message):
        if message.author.bot or not message.guild:
            return
        verdict = analyse(message.content)
        if verdict.level == "high":
            await message.delete()
            log = self.bot.get_channel(MOD_LOG_CHANNEL_ID)
            if log:
                await log.send(
                    f"Removed high-risk message from {message.author.mention} "
                    f"(score {verdict.score}): " + "; ".join(verdict.reasons))

async def setup(bot):
    await bot.add_cog(ScamGuard(bot))
