#!/usr/bin/env python3
"""Every remaining Love screen, defined once, emitted as web (gw-*) and mobile (gm-*)."""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from gen_lib import *

D = 'class="xs muted"'

# ---------- 02 preferences / filters ----------
prefs_who = card("Show me", "users", chips(["Women", "Men", "Non-binary people", "Everyone"], on=("Women",)) +
                 gap(8) + slider("Age", "30 – 42", 55) + slider("Distance", "within 25 km", 35))
prefs_intent = card("Looking for", "heart", '<div class="tabs"><div class="tab">Partner</div><div class="tab">Friends</div><div class="tab on">Both</div></div>' + gap(10) +
                    chips(["Life partner", "Long-term", "Short-term", "Figuring it out"], on=("Long-term", "Life partner")) + gap(8) +
                    chips(["Monogamous", "Ethically non-monogamous", "Polyamorous", "Open to discuss"], on=("Monogamous", "Open to discuss")))
prefs_deal = card("Dealbreakers", "ban", toggle("Smoking", "Hide people who smoke", True) + toggle("Wants kids", "Only show people who want kids", False) +
                  toggle("Shared language", "At least one language in common", True))
prefs_note = alert("shield-check", "Mutual by design: you only see people whose preferences include you too. Filters run on this device; anchors never learn them.")
web("02-preferences", "love.local · Preferences", "Preferences", "Who appears in your deck", [prefs_who, prefs_intent], [prefs_deal, prefs_note],
    btn("Save", icon="check"))
mob("02-preferences", "Preferences", [prefs_who, prefs_intent, prefs_deal], bottom=btn("Save", lg=True, style="width:100%"))

# ---------- 03 end of deck ----------
end = (center("sun", "That's everyone for today.", "Go outside. Your next deck is ready tomorrow morning.", "#ca8a04", "#fef9c3") + gap(10) +
       card("", None, '<div class="row between gap-4" style="justify-content:space-around">' + stat("24", "people seen") + stat("3", "likes sent") + stat("1", "new match") + "</div>") +
       gap(10) + card("Tonight in Groningen", "sparkles", lrow(ic("users"), "Board-game night at Café De Vlaamsche Reus", "Friendship mode · 20:00 · public event") +
                     lrow(ic("heart-handshake"), "You have 2 conversations waiting", "Marit replied 10 min ago", btn("Open", "outline"))))
web("03-deck-end", "love.local · Today's deck", "", raw=f'<div class="col" style="max-width:640px;margin:20px auto;width:100%">{end}</div>')
mob("03-deck-end", "", raw=f'<div class="col" style="padding-top:30px">{end}</div>', nav="deck")

# ---------- 04 waitlist ----------
wl = (center("map-pin", "Love isn't open in Zwolle yet", "Discovery opens once 500 verified people live within 25 km, with no group more than 2:1 out of balance.") + gap(6) +
      card("", None, '<div class="row between sm"><b>312 of 500 people</b><span class="muted">62 %</span></div><div class="progress" style="margin-top:8px;height:12px"><i style="width:62%"></i></div>'
           + gap(12) + '<div class="xs muted">Balance right now</div>' + slider("Women seeking men", "104", 58) + slider("Men seeking women", "151", 84) + slider("Seeking same gender", "57", 32)) +
      gap(6) + card("Open sooner", "send", '<div class="sm muted">Invite a friend you\'d trust on a first date. No rewards, no tricks.</div>' + gap(10) +
                    '<div class="row gap-2">' + btn("Share invite link", icon="send", grow=True) + btn("QR code", "outline", icon="qr-code") + "</div>") +
      gap(6) + '<div class="xs muted" style="text-align:center">Counted on your device from verified cards nearby. No server keeps this number.</div>')
web("04-waitlist", "love.local · Waitlist", "", raw=f'<div class="col" style="max-width:640px;margin:0 auto;width:100%">{wl}</div>')
mob("04-waitlist", "", raw=wl.replace('gap(6)', ''), nav="deck")

# ---------- 05 friends deck ----------
fcard_extra = ('<div class="shade"></div><div style="position:absolute;left:18px;right:18px;bottom:16px;color:#fff">'
               '<div style="font-size:26px;font-weight:700">Lena, 22</div><div class="sm" style="opacity:.9">&lt; 10 km · EN · DE · new in Groningen</div>'
               '<div class="row gap-2" style="margin-top:8px;flex-wrap:wrap"><span class="badge badge-glass">Climbing</span><span class="badge badge-glass">Board games</span><span class="badge badge-glass">Cooking</span></div></div>')
fpanel = (card("Friends mode", "users", '<div class="sm muted">No intent or relationship style here. Just people who want to hang out. Friends never pause your dating profile.</div>') +
          card("She'd like to", "sparkles", chips(["Find a climbing buddy", "Try the Noorderzon festival", "Practise Dutch"])) +
          alert("circle-help", "<b>Why this card?</b> You both climb, you both moved here this year, and you share English and German."))
fbtns = '<div class="row gap-3">' + btn("Pass", "outline", "x", lg=True, grow=True) + btn("Say hi", icon="smile", lg=True, grow=True) + "</div>"
web("05-friends-deck", "love.local · Friends", "Friends deck", "8 of 15 left · resets tomorrow",
    raw=f'<div class="row gap-4" style="flex:1;align-items:stretch"><div class="photo p2" style="width:420px;border-radius:20px">{fcard_extra}<div class="silhouette"></div></div>'
        f'<div class="col gap-3 grow">{fpanel}<div class="grow"></div>{fbtns}</div></div>',
    actions='<div class="tabs" style="width:240px"><div class="tab">Dating</div><div class="tab on">Friends</div></div>')
mob("05-friends-deck", "", raw='<div class="tabs" style="margin-bottom:10px"><div class="tab">Dating</div><div class="tab on">Friends</div></div>'
    f'<div class="photo p2" style="height:470px;border-radius:20px"><div class="silhouette"></div>{fcard_extra}</div>' + gap(12) + fbtns, nav="deck")

# ---------- 06 card preview (normal + discreet) ----------
def pv(discreet):
    if discreet:
        img = ('<div style="height:300px;border-radius:16px;background:var(--muted);display:flex;flex-direction:column;align-items:center;justify-content:center;gap:6px" class="muted">'
               + I("eye-off", "width:30px;height:30px") + '<span class="sm">Face shown after a match</span></div>')
        meta = "36–40 · &lt; 50 km · IT · NL · EN"
    else:
        img = photo("p3", 300)
        meta = "36 · &lt; 10 km · IT · NL · EN"
    return card("Discreet mode" if discreet else "Everyone verified", "eye-off" if discreet else "eye",
                img + gap(10) + f'<div class="row gap-2"><b>Luca</b>{I("shield-check", "color:var(--success)")}</div><div {D}>{meta}</div>' + gap(6) + chips(["Long-term", "Monogamous"]))
web("06-card-preview", "love.local · Preview", "Your card as others see it", "This is exactly what a verified person nearby sees", [pv(False)], [pv(True), alert("info", "Visitors without ID only ever see the blurred preview and the line under it. In Discreet mode even that is blank.")],
    btn("Back to editing", "outline", "chevron-left"), nav="profile")
mob("06-card-preview", "Preview", [pv(False)], nav="profile")
mob("06b-card-preview-discreet", "Preview · Discreet", [pv(True)], nav="profile")

# ---------- 07 focus full ----------
focus_list = "".join(lrow(av(c), n, s, btn("Close", "ghost")) for c, n, s in
                     [("", "Marit", "Video date Saturday"), ("p2", "Joost", "Last message 6 days ago"), ("p4", "Ilse", "Friends · choir"),
                      ("p3", "Sanne", "Last message 9 days ago"), ("p2", "Noor", "Friends · climbing"), ("p4", "Eva", "Last message 3 days ago"), ("p3", "Mira", "New today")])
focus = (center("layers", "7 of 7 conversations open", "Love keeps it to 7 at a time so each one gets real attention. Close one to see your new match.") +
         card("Waiting for you", "heart", lrow(f'<div class="avatar" style="background:#f5f5f5;filter:blur(3px)"></div>', "1 new match", "Opens when a conversation closes")) +
         card("Your conversations", "message-circle", focus_list))
web("07-focus-full", "love.local · Chats", "", raw=f'<div class="col gap-3" style="max-width:640px;margin:0 auto;width:100%">{focus}</div>', nav="chats")
mob("07-focus-full", "Focus", [center("layers", "7 of 7 open", "Close one to see your new match."), card("Your conversations", "message-circle", focus_list)], nav="chats")

# ---------- 08 budget empty ----------
bud = (center("heart", "That was today's last like", "Likes are limited to 12 a day so each one means something. They come back tomorrow at 06:00.") +
       card("Today", "activity", slider("Likes", "12 / 12", 100) + slider("Profile unlocks", "31 / 40", 77) + slider("Roses this week", "1 / 1", 100)) +
       alert("info", "You can still read and reply to every chat. Limits are enforced by the protocol and set by a vote of verified people, not sold: there is no way to buy more."))
web("08-budget-empty", "love.local · Today's deck", "", raw=f'<div class="col gap-3" style="max-width:600px;margin:0 auto;width:100%">{bud}</div>')
mob("08-budget-empty", "", raw=f'<div class="col gap-3" style="padding-top:20px">{bud}</div>', nav="deck")

# ---------- 09 report: pick messages ----------
def msg(t, me=False, sel=False):
    box = (('<span style="width:18px;height:18px;border-radius:5px;background:var(--primary);display:flex;align-items:center;justify-content:center;flex:none">'
            + I("check", "color:#fff;width:12px;height:12px") + "</span>") if sel else
           '<span style="width:18px;height:18px;border-radius:5px;border:1px solid var(--ring);flex:none"></span>')
    return (f'<div class="row gap-3" style="padding:6px 8px;border-radius:10px;{"background:#fff1f2" if sel else ""}">{box}'
            f'<div class="bubble {"me" if me else "them"}" style="max-width:none;{"margin-left:auto" if me else ""}">{t}</div></div>')
rep_msgs = (msg("Video date Thursday 20:00?") + msg("Sure, sounds good", True) +
            msg("Send me a photo first. A real one, you know what I mean", sel=True) + msg("Why so shy?", sel=True))
rep_side = (card("Reason", "flag", chips(["Sexual pressure", "Harassment", "Scam", "Fake profile", "Seems under 18", "Mode mismatch", "Other"], on=("Sexual pressure",))) +
            card("Add a note (optional)", "message-circle", '<div class="input" style="height:70px;align-items:flex-start;padding-top:10px">He kept pushing after I said no.</div>') +
            alert("shield-check", "Each message carries its sender's signature, so moderators can tell it wasn't edited. Only the moderators you chose see this."))
web("09-report", "love.local · Report", "Report Joost", "Pick the messages that show what happened", [card("Messages", "message-circle", rep_msgs)], [rep_side],
    btn("Cancel", "outline") + btn("Send report", "destructive", "flag"), nav="chats")
mob("09-report", "Report Joost", [card("Pick messages", "message-circle", rep_msgs), card("Reason", "flag", chips(["Sexual pressure", "Harassment", "Scam", "Fake profile", "Other"], on=("Sexual pressure",)))],
    bottom=btn("Send report", "destructive", "flag", lg=True, style="width:100%"))

# ---------- 10 scam warning detail ----------
scam = (center("shield-alert", "Why you're seeing this", "The message mentions money for travel from someone you haven't met. That's the most common pattern in dating scams.", "#b45309", "#fef3c7") +
        card("Common signs", "info", check("Asks for money, crypto or gift cards", on=True) + check("Urgent story: ferry, visa, hospital, customs", on=True) +
             check("Wants to move to another app quickly", on=False) + check("Avoids video dates", on=False)) +
        card("What you can do", "heart-handshake", lrow(ic("video"), "Suggest a video date", "Real people usually say yes") +
             lrow(ic("flag"), "Report", "Moderators can warn others") + lrow(ic("x"), "It's fine, dismiss", "We won't show this again for this chat")) +
        '<div class="xs muted" style="text-align:center">Checked on your device only. Nothing was sent anywhere.</div>')
web("10-scam-why", "love.local · Chats", "", raw=f'<div class="col gap-3" style="max-width:620px;margin:0 auto;width:100%">{scam}</div>', nav="chats")
mob("10-scam-why", "Scam warning", [scam])

# ---------- 11 nudity shield ----------
blur = ('<div class="photo p2" style="width:240px;height:300px;border-radius:16px;filter:blur(0)"><div style="position:absolute;inset:0;backdrop-filter:blur(26px);'
        'background:rgba(0,0,0,.25);display:flex;flex-direction:column;align-items:center;justify-content:center;gap:8px;color:#fff;text-align:center;padding:16px">'
        + I("eye-off", "width:30px;height:30px;color:#fff") + '<b>This photo may contain nudity</b><span class="xs" style="opacity:.85">Blurred on your device</span>'
        '<div class="row gap-2" style="margin-top:6px"><span class="badge badge-glass" style="height:30px;padding:0 12px">Show</span><span class="badge badge-glass" style="height:30px;padding:0 12px">Block and report</span></div></div></div>')
shield_chat = ('<div class="col gap-2">' + '<div class="bubble them">hey 😏</div>' + f'<div style="align-self:flex-start">{blur}</div>' +
               '<div class="bubble them">surprise</div></div>')
web("11-nudity-shield", "love.local · Chats", "Chat with Tim", "Matched yesterday", [card("", None, shield_chat)],
    [card("Nudity shield", "shield-check", '<div class="sm muted">Images that look explicit arrive blurred. You decide whether to look. Turn it off in Settings.</div>'),
     alert("info", "Unsolicited nudes are a reportable reason. Reports include the image only if you choose to attach it.")], nav="chats")
mob("11-nudity-shield", "Tim", raw=shield_chat)

# ---------- 12 share my date ----------
share = (card("Date plan", "map-pin", lrow(av(), "Marit, 34", "Verified · matched 9 days ago") +
              '<div class="input" style="color:var(--foreground);margin-top:6px">' + I("map-pin", "color:var(--muted-foreground)") + 'Café Wolff, Grote Markt</div>' + gap(8) +
              '<div class="row gap-2"><div class="input grow" style="color:var(--foreground)">' + I("timer", "color:var(--muted-foreground)") + 'Sat 17 Jan, 14:00</div></div>') +
         card("Check-in timer", "timer", toggle("Ask me at 16:00 if I'm OK", "If you don't answer within 30 minutes, your friend gets a nudge", True)) +
         card("Share with", "users", lrow(ic("user"), "Anouk", "via your phone's share menu", badge("Selected", "default"))) +
         '<div class="xs muted" style="text-align:center">Sent from your device to Anouk directly. Love never sees the plan.</div>')
web("12-share-date", "love.local · Share my date", "Share my date", "Let a friend know where you'll be",
    raw=f'<div class="col gap-3" style="max-width:640px;width:100%">{share}<div class="row">{btn("Share plan", icon="send", lg=True)}</div></div>', nav="chats")
mob("12-share-date", "Share my date", [share], bottom=btn("Share plan", icon="send", lg=True, style="width:100%"))

# ---------- 13 post-call ----------
feel = ['<span style="font-size:34px">😊</span>', '<span style="font-size:34px">🙂</span>', '<span style="font-size:34px">😐</span>', '<span style="font-size:34px">😕</span>', '<span style="font-size:34px">😟</span>']
feel_row = '<div class="row center gap-3">' + "".join(f'<div class="roundbtn" style="{"border:2px solid var(--primary)" if i == 0 else ""}">{f}</div>' for i, f in enumerate(feel)) + "</div>"
post = (center("video", "How did that feel?", "Video date with Marit · 18 minutes. Only you see your answer.") + feel_row + gap(8) +
        card("", None, check("I'd like to meet in person", on=True) + check("Something felt off", on=False)) +
        '<div class="row gap-2">' + btn("Plan a date", icon="map-pin", lg=True, grow=True) + btn("Skip", "ghost", lg=True) + "</div>" +
        '<div class="xs muted" style="text-align:center">Your answer only tunes your own deck, on this device.</div>')
web("13-post-call", "love.local · Video date ended", "", raw=f'<div class="col gap-3" style="max-width:560px;margin:20px auto;width:100%">{post}</div>', nav="chats")
mob("13-post-call", "", raw=f'<div class="col gap-3" style="padding-top:40px">{post}</div>')

# ---------- 14 post-date check-in ----------
pdc = (center("heart-handshake", "Did you meet Marit?", "You planned to meet on Saturday. A quick, private check-in.") +
       '<div class="row gap-2">' + btn("Yes, we met", lg=True, grow=True) + btn("Didn't happen", "outline", lg=True, grow=True) + "</div>" +
       card("Would you see her again?", None, '<div class="row gap-2">' + btn("Yes", "outline", "heart", grow=True, style="border-color:var(--primary);color:var(--primary)") +
            btn("Maybe", "outline", grow=True) + btn("No", "outline", grow=True) + "</div>") +
       card("", None, check("I felt safe", on=True) + check("Something happened I want to report", on=False)) +
       '<div class="xs muted" style="text-align:center">Stays on your device. It\'s the best signal for your next deck.</div>')
web("14-post-date", "love.local · Check-in", "", raw=f'<div class="col gap-3" style="max-width:560px;margin:10px auto;width:100%">{pdc}</div>', nav="chats")
mob("14-post-date", "", raw=f'<div class="col gap-3" style="padding-top:30px">{pdc}</div>')

# ---------- 15 blocked people ----------
blk = "".join(lrow(ic("ban", "#fee2e2", "var(--destructive)"), n, s, btn("Unblock", "ghost")) for n, s in
              [("Joost", "Blocked 13 Dec · reported"), ("Tim", "Blocked 2 Dec"), ("Someone you never matched", "Blocked from their card · 20 Nov")])
blkcard = card("3 people blocked", "ban", blk)
blknote = alert("info", "Blocked people can't see your card or write to you, and your photos are locked to them. They aren't told. Unblocking doesn't restore old chats.")
web("15-blocked", "love.local · Blocked people", "Blocked people", "", [blkcard], [blknote], nav="settings")
mob("15-blocked", "Blocked people", [blkcard, blknote], nav="settings")

# ---------- 16 labelers ----------
lab = "".join(lrow(ic(i, bg, fg), n, s, f'<div class="switch{" on" if on else ""}"></div>') for i, bg, fg, n, s, on in [
    ("heart", "#fff1f2", "var(--primary)", "Love community labeler", "Default · stichting Love · 412 labels this month", True),
    ("users", "#ede9fe", "#7c3aed", "COC Groningen", "LGBTQ+ safety · harassment, outing threats", True),
    ("shield-alert", "#fef3c7", "#b45309", "Scam Watch NL", "Known scam scripts and fake profiles", False),
    ("flag", "#dcfce7", "var(--success)", "Women's Safety Network", "Harassment and stalking reports", False)])
labcard = card("Labelers you trust", "flag", lab, btn("Add by link", "outline", "qr-code", style="height:30px;font-size:12px"))
labnote = card("How labelers work", "info", '<div class="sm muted">A labeler is a group that checks reports and marks cards (scam, harassment, fake). Labels hide cards for you only. Every label has a reason, an expiry and an appeal path. Pick several; nobody controls them all.</div>')
web("16-labelers", "love.local · Labelers", "Moderation you choose", "", [labcard], [labnote], nav="settings")
mob("16-labelers", "Labelers", [labcard, labnote], nav="settings")

# ---------- 17 link device ----------
qr = ('<div style="width:190px;height:190px;border-radius:14px;border:1px solid var(--border);padding:12px;background:#fff;margin:0 auto">'
      '<svg viewBox="0 0 21 21" width="166" height="166" shape-rendering="crispEdges"><g fill="#0a0a0a"><rect width="7" height="7"/><rect x="1" y="1" width="5" height="5" fill="#fff"/><rect x="2" y="2" width="3" height="3"/>'
      '<rect x="14" width="7" height="7"/><rect x="15" y="1" width="5" height="5" fill="#fff"/><rect x="16" y="2" width="3" height="3"/><rect y="14" width="7" height="7"/><rect x="1" y="15" width="5" height="5" fill="#fff"/><rect x="2" y="16" width="3" height="3"/>'
      '<rect x="8" y="1" width="2" height="2"/><rect x="11" y="3" width="2" height="3"/><rect x="8" y="8" width="5" height="1"/><rect x="15" y="9" width="3" height="2"/><rect x="1" y="9" width="3" height="2"/>'
      '<rect x="9" y="11" width="3" height="3"/><rect x="16" y="14" width="3" height="3"/><rect x="9" y="16" width="2" height="4"/><rect x="13" y="18" width="4" height="2"/><rect x="5" y="10" width="2" height="2"/></g></svg></div>')
link_steps = card("Link a new device", "smartphone", qr + gap(12) + '<div class="sm muted" style="text-align:center">Open Love on the new device and choose "I already use Love". Scan this code.</div>' +
                  gap(8) + '<div class="row center gap-2 xs muted">' + I("refresh-cw", "width:12px;height:12px") + "Code renews in 0:52</div>")
link_info = card("What happens", "key-round", lrow(ic("check", "#dcfce7", "var(--success)"), "The new device gets its own key", "Your main key never leaves this phone") +
                 lrow(ic("check", "#dcfce7", "var(--success)"), "Matches and chats sync to it", "End-to-end encrypted, device to device") +
                 lrow(ic("check", "#dcfce7", "var(--success)"), "Remove it any time", "From any of your other devices"))
web("17-link-device", "love.local · Link a device", "Link a device", "", [link_steps], [link_info], nav="settings")
mob("17-link-device", "Link a device", [link_steps, alert("key-round", "The new device gets its own key. Remove it any time from Settings.")], nav="settings")

# ---------- 18 backup + recovery card ----------
words = " ".join(f'<span class="badge badge-outline kbd" style="height:26px">{i+1}. {w}</span>' for i, w in enumerate(
    "harbor tulip violin meadow canal lantern orbit copper willow fable quartz ember".split()))
rcard = card("Recovery card", "id-card", '<div style="border:2px dashed var(--border);border-radius:12px;padding:14px">'
             '<div class="row between"><b class="row gap-2">' + I("heart", "color:var(--primary)") + 'Love recovery card</b><span class="xs muted">Luca · printed 2 Sep</span></div>'
             f'<div class="row gap-2" style="flex-wrap:wrap;margin-top:10px">{words}</div></div>' + gap(10) +
             '<div class="row gap-2">' + btn("Print", icon="send", grow=True) + btn("I've stored it", "outline", grow=True) + "</div>")
bkp = card("Encrypted backup", "key-round", toggle("Back up with a passkey", "Last backup today · iCloud Drive", True) + toggle("Also keep a copy on my home node", "Raspberry Pi", True) +
           '<div class="xs muted">The backup is locked with your passkey. iCloud only ever sees scrambled data.</div>')
web("18-backup", "love.local · Backup", "If you lose your phone", "Set up at least two ways back in", [bkp, card("Another linked device", "smartphone", lrow(ic("check", "#dcfce7", "var(--success)"), "2 devices linked", "Either can restore you"))], [rcard], nav="settings")
mob("18-backup", "Backup and recovery", [bkp, rcard], nav="settings")

# ---------- 19 recovery (lost all devices) ----------
rec = (center("key-round", "Welcome back", "Lost your phone? Choose how to get your identity back.") +
       radio("Use my passkey backup", "Fastest. Restores matches, chats and settings.", True, "Recommended") +
       radio("Type my recovery card words", "12 words from the card you printed") +
       radio("Scan a QR from another device", "If you still have a laptop or home node linked") +
       radio("Verify my ID again", "Last resort: a fresh start. Matches are lost; you can re-add your photos. 90-day wait if you re-registered recently."))
web("19-recovery", "love.local · Restore", "", raw=f'<div class="col" style="max-width:620px;margin:0 auto;width:100%">{rec}<div class="row">{btn("Continue", lg=True, icon="chevron-right")}</div></div>', nav="settings")
mob("19-recovery", "", raw=f'<div class="col" style="padding-top:16px">{rec}</div>', bottom=btn("Continue", lg=True, style="width:100%"))

# ---------- 20 export ----------
exp = card("What's included", "layers", check("Profile, photos and films", on=True) + check("Matches and chats", "Including attachments", on=True) +
           check("Preferences and ranking model", on=True) + check("Key event log and device list", "For nerds: CBOR, verifiable", on=True)) + \
      card("Format", "send", '<div class="tabs"><div class="tab on">Readable (JSON + files)</div><div class="tab">Raw (CBOR)</div></div>') + \
      alert("lock", "The export is a single file encrypted with a passphrase you choose. It is created on this device; nothing is uploaded.")
web("20-export", "love.local · Export", "Export everything", "Your data, your copy", [exp], [card("Size", "activity", stat("184 MB", "about 2 minutes") + gap(10) + btn("Create export", icon="send", lg=True, style="width:100%"))], nav="settings")
mob("20-export", "Export", [exp], bottom=btn("Create export", icon="send", lg=True, style="width:100%"), nav=None)

# ---------- 21 delete identity ----------
dele = (center("ban", "Delete your identity?", "This can't be undone.", "var(--destructive)", "#fee2e2") +
        card("What happens", "info", lrow(ic("check"), "Your card disappears from every deck", "Within minutes on most anchors, at most 7 days") +
             lrow(ic("check"), "Chats are deleted on both sides", "Official apps delete them; screenshots can't be undone") +
             lrow(ic("check"), "Your keys are revoked and wiped", "On all linked devices") +
             lrow(ic("info"), "Your verification slot rests for 90 days", "You can verify again after that")) +
        check("Export my data first", on=True) +
        '<div class="input" style="color:var(--foreground)">Type DELETE to confirm</div>')
web("21-delete", "love.local · Delete", "", raw=f'<div class="col gap-3" style="max-width:600px;margin:0 auto;width:100%">{dele}<div class="row gap-3">{btn("Cancel", "outline", lg=True, grow=True)}{btn("Delete everything", "destructive", "ban", lg=True, grow=True)}</div></div>', nav="settings")
mob("21-delete", "", raw=f'<div class="col gap-3" style="padding-top:10px">{dele}</div>', bottom=btn("Delete everything", "destructive", lg=True, style="width:100%"))

# ---------- 22 paused / welcome back ----------
paused = (center("heart-handshake", "Your profile is paused", "Nobody sees your card. Your chats are still here.", "var(--primary)") +
          card("", None, lrow(av("p3"), "Paused since 4 March", "You and Marit tapped \"We're together\"") +
               lrow(ic("message-circle"), "Chats", "Still open, still private")) +
          card("Ready to look again?", "heart", '<div class="sm muted">Welcome back. No questions. Your preferences are as you left them.</div>' + gap(10) + btn("Unpause my profile", lg=True, style="width:100%")) +
          '<div class="row center">' + btn("Delete Love instead", "ghost", style="color:var(--muted-foreground)") + "</div>")
web("22-paused", "love.local · Paused", "", raw=f'<div class="col gap-3" style="max-width:560px;margin:0 auto;width:100%">{paused}</div>', nav="profile")
mob("22-paused", "", raw=f'<div class="col gap-3" style="padding-top:30px">{paused}</div>', nav="profile")

# ---------- 23 partner link ----------
pl = (center("heart-handshake", "Sam wants to show your link", "If you agree, both your cards say \"Partnered with Sam\" / \"Partnered with Noor\". Either of you can remove it any time.") +
      card("", None, lrow(av("p4"), "Sam, 38", "Verified · ethically non-monogamous") + lrow(av("p2"), "You (Noor)", "Ethically non-monogamous")) +
      card("Show on", "eye", toggle("Dating card", "", True) + toggle("Friends card", "", False)) +
      alert("shield-check", "Both of you sign the link, so nobody can claim a partner who didn't agree."))
plbtn = '<div class="row gap-3">' + btn("Not now", "outline", lg=True, grow=True) + btn("Co-sign link", icon="check", lg=True, grow=True) + "</div>"
web("23-partner-link", "love.local · Partner link", "", raw=f'<div class="col gap-3" style="max-width:600px;margin:0 auto;width:100%">{pl}{plbtn}</div>', nav="profile")
mob("23-partner-link", "Partner link", [pl], bottom=plbtn)

# ---------- 24 help the network ----------
hn = (card("Help the network", "server", toggle("Help as an anchor", "Store encrypted data and relay for others nearby", True) +
           toggle("Also relay video dates", "Uses more bandwidth; separate cap", False) +
           toggle("Only when plugged in and on Wi-Fi", "Never on battery or mobile data", True)) +
      card("Limits", "activity", slider("Storage", "10 GB", 30) + slider("Monthly traffic", "20 GB", 40)) +
      alert("lock", "You only ever handle scrambled data. You can't read anyone's photos or messages, and they can't read yours."))
hn_stats = card("This month", "network", '<div class="row gap-4">' + stat("2.1 GB", "relayed") + stat("340", "people helped") + stat("99.2 %", "online") + "</div>")
web("24-help-network", "love.local · Help the network", "Help the network", "Love has no servers. People like you are the network.", [hn], [hn_stats], nav="hood")
mob("24-help-network", "Help the network", [hn], nav="settings")

# ---------- 25 home node pairing ----------
desk_chrome = ('<div class="chrome" style="justify-content:space-between"><div class="row gap-2"><span class="dot" style="background:#f87171"></span><span class="dot" style="background:#fbbf24"></span>'
               '<span class="dot" style="background:#4ade80"></span></div><span class="sm muted">Love for macOS</span><span style="width:60px"></span></div>')
hnode = (card("Keep me reachable when my phone sleeps", "house", '<div class="sm muted">This computer becomes your home node: it holds your mailbox and releases your photos to verified people while your phone is asleep. It never holds your main key.</div>' +
              gap(10) + toggle("Use this computer as my home node", "", True) + toggle("Start when I log in", "", True)) +
         card("Pair with your phone", "smartphone", qr + gap(8) + '<div class="sm muted" style="text-align:center">On your phone: Settings → Devices → Link</div>'))
web("25-home-node", "", "Home node", "Love for desktop", [hnode], [card("Status", "activity", lrow(ic("check", "#dcfce7", "var(--success)"), "Reachable from the internet", "Router port opened automatically (UPnP)") +
                                                              lrow(ic("check", "#dcfce7", "var(--success)"), "Mailbox", "3 messages held while your phone slept"))], nav="settings", chrome_extra=desk_chrome)
mob("25-home-node", "Home node", [card("Pair a home node", "house", '<div class="sm muted">Scan the code shown by Love on your laptop, NAS or Raspberry Pi.</div>' + gap(10) +
                                       '<div style="height:240px;border-radius:16px;background:#111;display:flex;align-items:center;justify-content:center">' +
                                       '<div style="width:170px;height:170px;border:3px solid #fff;border-radius:18px"></div></div>'),
                                  alert("key-round", "Your home node gets its own key. It can't post or chat as you, and you can remove it any time.")], nav="settings")

# ---------- 26 is this the real app ----------
real = (center("shield-check", "This is the real Love", "Release 0.9.2 · matches the public release record", "var(--success)", "#dcfce7") +
        card("Checks", "check", lrow(ic("check", "#dcfce7", "var(--success)"), "Code fingerprint matches", '<span class="kbd">sha256 9f3c…a1e7</span>') +
             lrow(ic("check", "#dcfce7", "var(--success)"), "Signed by 2 of 3 maintainers", "Anouk V., Pieter de J. · keys published") +
             lrow(ic("check", "#dcfce7", "var(--success)"), "Rebuilt independently", "3 outside builders got the same result") +
             lrow(ic("check", "#dcfce7", "var(--success)"), "Listed in the public release log", "Entry 1,204")) +
        alert("info", "Love has no trademark, so copies can exist. Only builds that pass these checks are the real one."))
web("26-real-app", "love.local · About", "", raw=f'<div class="col gap-3" style="max-width:620px;margin:0 auto;width:100%">{real}</div>', nav="settings")
mob("26-real-app", "Is this the real app?", [real])

# ---------- 27 offline ----------
offbar = '<div class="row gap-2 sm" style="background:#fef3c7;color:#78350f;border-radius:10px;padding:10px 14px">' + I("wifi") + "<b>Offline.</b> Messages will send when you're back. Your deck still works.</div>"
offchat = ('<div class="col gap-2">' + '<div class="bubble them">See you at Wolff at 2?</div>' +
           '<div class="bubble me" style="opacity:.6">Yes! I\'ll be the one with the bird book</div>' +
           '<div class="xs muted" style="align-self:flex-end" class="row gap-2">' + I("timer", "width:12px;height:12px") + ' Waiting to send</div></div>')
web("27-offline", "love.local · Chats", "Marit", "", [offbar, card("", None, offchat)],
    [card("Connection", "network", lrow(ic("x", "#fee2e2", "var(--destructive)"), "No internet", "Retrying in 8 s · gently, not hammering") +
          lrow(ic("check", "#dcfce7", "var(--success)"), "Home node on your LAN", "Still reachable over Wi-Fi"))], nav="chats")
mob("27-offline", "Marit", [offbar, offchat])

# ---------- 28 incoming call ----------
ring_web = ('<div class="card" style="width:420px;padding:26px;text-align:center;border-radius:22px;box-shadow:0 30px 80px rgba(0,0,0,.35)">'
            '<div class="photo" style="width:110px;height:110px;border-radius:50%;margin:0 auto"><div class="silhouette" style="width:90%"></div></div>'
            '<div class="h2" style="margin-top:14px">Marit is calling</div><div class="sm muted">Video date · your camera will start off</div>'
            '<div class="row gap-3" style="margin-top:20px">' + btn("Decline", "outline", "phone-off", lg=True, grow=True) + btn("Answer", icon="video", lg=True, grow=True, style="background:var(--success)") + "</div></div>")
web("28-incoming-call", "love.local · Chats", "Chats", "", [card("", None, offchat.replace("opacity:.6", ""))], nav="chats", overlay=ring_web)
mob("28-incoming-call", "", cls="theme-dark", raw=(
    '<div class="col" style="align-items:center;text-align:center;padding-top:70px;height:100%">'
    '<div class="sm" style="color:#a3a3a3">Love · video date</div><div class="h1" style="margin-top:6px">Marit</div>'
    '<div class="photo" style="width:150px;height:150px;border-radius:50%;margin-top:30px"><div class="silhouette" style="width:90%"></div></div>'
    '<div class="sm" style="color:#a3a3a3;margin-top:18px">Your camera starts off</div><div class="grow"></div>'
    '<div class="row" style="justify-content:space-around;width:100%;padding-bottom:40px">'
    '<div class="col" style="align-items:center;gap:8px"><div class="roundbtn" style="width:72px;height:72px;background:var(--destructive);border-color:var(--destructive)">' + I("phone-off", "color:#fff") + '</div><span class="xs">Decline</span></div>'
    '<div class="col" style="align-items:center;gap:8px"><div class="roundbtn" style="width:72px;height:72px;background:var(--success);border-color:var(--success)">' + I("video", "color:#fff") + '</div><span class="xs">Answer</span></div>'
    "</div></div>"))

# ---------- mobile-only: onboarding steps ----------
def step(n, total=7):
    return f'<div class="sm muted">Step {n} of {total}</div><div class="progress" style="margin-top:6px"><i style="width:{n/total*100:.0f}%"></i></div>'
mob("29-onb-faceid", "", raw=step(2) + center("scan-face", "Lock Love with Face ID", "This creates your keys inside your phone's secure chip. No password, no account server.") +
    gap(10) + alert("info", "Nobody can reset this for you, so next we'll set up a backup together."), bottom=btn("Use Face ID", icon="scan-face", lg=True, style="width:100%"))
cap = ('<div class="photo p3" style="height:470px;border-radius:24px"><div class="silhouette" style="width:60%"></div>'
       '<div style="position:absolute;inset:40px 50px 90px;border:3px dashed rgba(255,255,255,.8);border-radius:50% 50% 45% 45%"></div>'
       '<div class="row gap-2" style="position:absolute;top:12px;left:12px"><span class="badge badge-glass">' + I("sun") + 'More light, please</span></div>'
       '<div style="position:absolute;top:12px;right:12px" class="badge badge-glass">0:07 / 0:15</div>'
       '<div style="position:absolute;bottom:18px;left:50%;transform:translateX(-50%);width:72px;height:72px;border-radius:50%;border:5px solid #fff;display:flex;align-items:center;justify-content:center"><div style="width:30px;height:30px;border-radius:6px;background:#ef4444"></div></div></div>')
mob("30-onb-capture", "", raw=step(4) + gap(10) + '<div class="h2">Record a short film</div><div class="sm muted" style="margin:4px 0 10px">Say hi, show your smile. 15 seconds max. Captions are made on your phone.</div>' + cap)
mob("31-onb-lookingfor", "", raw=step(5) + gap(10) + '<div class="h2">What are you looking for?</div>' + gap(10) + prefs_intent + gap(10) +
    card("", None, slider("Age", "30 – 42", 55) + slider("Distance", "within 25 km", 35)), bottom=btn("Continue", lg=True, style="width:100%"))
mob("32-onb-safetynet", "", raw=step(6) + gap(10) + '<div class="h2">Your safety net</div>' + gap(10) +
    radio("Back up with Face ID", "Encrypted, stored in iCloud. Recommended.", True) + radio("Print a recovery card", "12 words on paper") + radio("Later", "We'll remind you once, gently") +
    gap(6) + '<div class="h2" style="font-size:18px">Who sees your face?</div>' + gap(8) +
    radio("Everyone verified", "Photos unlock one at a time", True) + radio("Only my matches", "Discreet mode", badge="Discreet"), bottom=btn("Continue", lg=True, style="width:100%"))
mob("33-onb-ready", "", raw=step(7) + center("check", "You're verified and ready", "Real person, 18+. Nobody, including us, saw your ID.", "var(--success)", "#dcfce7") +
    card("", None, '<div class="row" style="justify-content:space-around">' + stat("1,240", "people nearby") + stat("186", "match you") + "</div>") + gap(6) +
    alert("timer", "Your proof is finishing in the background (about 20 s). You can start browsing now."), bottom=btn("See my first deck", icon="layers", lg=True, style="width:100%"))

# ---------- mobile-only: lock screen push ----------
def lock(cls, rows):
    return mob(cls, "", cls="theme-dark", raw=(
        '<div class="col" style="align-items:center;padding-top:30px;color:#fff"><div style="font-size:18px;opacity:.8">Saturday 17 January</div>'
        '<div style="font-size:84px;font-weight:600;letter-spacing:-2px;line-height:1.1">9:41</div></div>'
        '<div class="col gap-2" style="margin-top:30px">' + rows + "</div>"))
def note(title, body, when="now"):
    return ('<div class="row gap-3" style="background:rgba(60,60,60,.75);border-radius:18px;padding:12px 14px;color:#fff">'
            '<div style="width:38px;height:38px;border-radius:10px;background:var(--primary);display:flex;align-items:center;justify-content:center;flex:none">' + I("heart", "color:#fff") + "</div>"
            f'<div class="grow"><div class="row between xs" style="opacity:.7"><span>LOVE</span><span>{when}</span></div><div class="sm"><b>{title}</b></div><div class="sm" style="opacity:.9">{body}</div></div></div>')
lock("34-lockscreen", note("Marit", "Lauwersmeer on Saturday then? ☕") + note("It's a match", "You and Marit like each other", "2m ago"))
lock("35-lockscreen-hidden", note("Love", "New message") + note("Love", "New activity", "2m ago"))

# ---------- mobile-only: app lock, disguised icon, panic wipe ----------
mob("36-app-lock", "", raw=center("lock", "Love is locked", "Use Face ID to open") + gap(20) +
    '<div class="row center">' + btn("Unlock with Face ID", icon="scan-face", lg=True) + "</div>" + gap(10) + '<div class="row center">' + btn("Use passcode", "ghost") + "</div>")
icons = [("Love", "heart", "var(--primary)", True), ("Notes", "layers", "#ca8a04", False), ("Weather", "sun", "#0ea5e9", False), ("Calc", "activity", "#525252", False)]
igrid = '<div style="display:grid;grid-template-columns:repeat(4,1fr);gap:12px">' + "".join(
    f'<div class="col" style="align-items:center;gap:6px"><div style="width:62px;height:62px;border-radius:16px;background:{c};display:flex;align-items:center;justify-content:center;{"outline:3px solid var(--primary);outline-offset:3px" if on else ""}">'
    + I(i, "color:#fff;width:28px;height:28px") + f'</div><span class="xs">{n}</span></div>' for n, i, c, on in icons) + "</div>"
mob("37-disguised-icon", "App icon", [card("Choose how Love looks on your home screen", "eye-off", igrid + gap(12) +
    '<div class="xs muted">The name under the icon changes too. Notifications follow your "Hide names and text" setting.</div>'),
    toggle("Hide Love from recent apps", "", True)], nav="settings")
mob("38-panic-wipe", "Panic wipe", [card("Panic wipe", "ban", '<div class="sm muted">Erase Love from this phone in one move. Your identity survives in your backup, so you can restore later somewhere safe.</div>' +
    gap(10) + toggle("Triple-press the side button", "Wipes immediately, no confirmation", False) + toggle("Wrong passcode 5 times", "", True) + toggle("Shortcut on the lock screen", "", False), tint=("#fecaca", "#fef2f2")),
    alert("info", "Wiping removes the app's data on this device only. Matches see nothing unusual.")], nav="settings")

# ---------- mobile counterparts of existing web screens ----------
mob("39-lookaround", "", raw='<div class="row between" style="height:40px"><div class="h2" style="font-size:20px">Around Groningen</div><span class="badge badge-secondary">Visitor</span></div>' +
    '<div class="row gap-3" style="margin:6px 0 12px">' + card("", None, stat("1,240", "verified nearby"), style="flex:1") + card("", None, stat("186", "match you"), style="flex:1") + "</div>" +
    '<div class="photo" style="height:330px;border-radius:20px;filter:blur(9px);transform:scale(.97)"><div class="silhouette"></div></div>' +
    '<div class="sm" style="margin-top:8px"><b>34</b> <span class="muted">· &lt; 10 km · NL EN IT</span> ' + badge("Long-term") + "</div>" + gap(10) +
    card("", None, '<div class="sm"><b>Faces are shown only to verified people.</b></div><div class="xs muted">Verify in about 2 minutes. Your draft comes with you.</div>' + gap(8) +
         btn("Verify now", icon="shield-check", style="width:100%")), nav="deck")
mob("40-profile", "", raw='<div class="row between" style="height:44px"><div class="h2 row gap-2">Luca, 36 ' + I("shield-check", "color:var(--success)") + "</div>" + btn("Preview", "outline", "eye") + "</div>" +
    '<div style="display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin:8px 0 12px">' +
    "".join(f'<div class="photo {c}" style="height:{h}px;border-radius:12px"><div class="silhouette"></div></div>' for c, h in [("p3", 150), ("", 150), ("p2", 150), ("p4", 110), ("p3", 110)]) +
    '<div style="height:110px;border-radius:12px;border:2px dashed var(--border);display:flex;align-items:center;justify-content:center" class="muted">' + I("camera") + "</div></div>" +
    card("Looking for", "heart", '<div class="row between sm"><span class="muted">Intent</span>' + badge("Long-term", "default") + '</div><div class="row between sm" style="margin-top:6px"><span class="muted">Style</span>' + badge("Monogamous") + "</div>") + gap(10) +
    card("Who sees your face?", "eye-off", '<div class="sm">Everyone verified</div>', btn("Change", "ghost", style="height:28px;font-size:12px")), nav="profile")
mob("41-settings", "Settings", [card("Your devices", "smartphone", lrow(ic("smartphone"), "iPhone", "This device") + lrow(ic("server"), "Raspberry Pi", "Home node · online")),
    card("Privacy and safety", "shield-check", toggle("Lock Love", "Face ID", True) + toggle("Read receipts", "Off by default", False) + toggle("Blur unexpected nudes", "", True) + toggle("Hide names in notifications", "", False)),
    card("", None, lrow(ic("key-round"), "Backup and recovery", "", I("chevron-right")) + lrow(ic("languages"), "Language", "English", I("chevron-right")))], nav="settings", back=False)
mob("42-notifications", "Notifications", [card("", None,
    lrow(av(), "It's a match with Marit", "She sent you a rose · 2 min") + lrow(av("p4"), "Ilse sent a message", "\"Choir ran late, sorry!\" · 14 min") +
    lrow(ic("phone-off", "#fee2e2", "var(--destructive)"), "Missed video date from Joost", "Yesterday") + lrow(ic("map-pin", "#dcfce7", "var(--success)"), "Friends mode is open nearby", "Monday") +
    lrow(ic("key-round"), "A browser was linked", "Not you? Remove it · Sunday")), '<div class="xs muted row gap-2">' + I("lock", "width:12px;height:12px") + "Nobody sees who liked you before it's a match.</div>"], nav="chats")
mob("43-graduation", "", raw=center("heart-handshake", "You and Marit are together", "Congratulations. This is what Love is for.") +
    radio("Pause my profile", "Disappears within 7 days. Chat stays.", True, "Recommended") + radio("Keep looking", "For open and polyamorous relationships") +
    card("", None, '<div class="h2">38,413</div><div class="xs muted">people found someone here · 21,908 left together</div>', style="background:#0a0a0a;color:#fff;border-color:#262626"),
    bottom=btn("Done", icon="check", lg=True, style="width:100%"))
mob("44-block", "End things with Joost?", [radio("Unmatch", "Chat disappears for both of you"), radio("Block", "Never see each other again; photos lock to him", True),
    card("", None, check("Also report Joost", "To the moderators you trust, with messages you pick", on=True) + gap(6) + chips(["Sexual pressure", "Harassment", "Scam", "Fake"], on=("Sexual pressure",))),
    alert("info", "He isn't told why. Screenshots he may have taken can't be undone.")], bottom=btn("Block and report", "destructive", "ban", lg=True, style="width:100%"))
mob("45-travel", "Travel mode", [card("", None, '<div class="input" style="color:var(--foreground)">' + I("search", "color:var(--muted-foreground)") + "Utrecht</div>" + gap(10) +
    '<div style="height:170px;border-radius:12px;background:#eef2f3;display:flex;align-items:center;justify-content:center"><svg viewBox="0 0 200 120" width="220"><polygon points="100,20 140,42 140,86 100,108 60,86 60,42" fill="rgba(225,29,72,.12)" stroke="#e11d48" stroke-width="2"/><text x="78" y="68" font-size="13" font-weight="600" font-family="Inter,system-ui">Utrecht</text></svg></div>'),
    card("When", "timer", '<div class="sm">Fri 9 – Sun 11 Jan</div>'), radio("Just looking", "Your card stays in Groningen", True), radio("Move my card there", "\"Visiting 9–11 Jan\", moves back after")],
    bottom=btn("Browse Utrecht", icon="map-pin", lg=True, style="width:100%"))

# ---------- variants ----------
deck_card = ('<div class="photo" style="flex:1;border-radius:20px;height:520px"><div class="silhouette"></div><div class="shade"></div>'
             '<div style="position:absolute;left:18px;bottom:16px;color:#fff"><div style="font-size:28px;font-weight:700">Marit, 34</div><div class="sm" style="opacity:.9">&lt; 10 km · NL · EN · IT</div></div></div>')
deck_btns = ('<div class="row center" style="gap:18px;padding:14px 0 4px"><div class="roundbtn">' + I("x") + '</div><div class="roundbtn" style="width:50px;height:50px">' +
             I("flower-2", "color:#be123c") + '</div><div class="roundbtn" style="background:var(--primary);border-color:var(--primary)">' + I("heart", "color:#fff") + "</div></div>")
mob("46-dark-deck", "", cls="theme-dark", raw='<div class="row gap-2" style="color:var(--primary);font-weight:700;font-size:20px;height:44px">' + I("heart") + " Love</div>" + deck_card + deck_btns, nav="deck")
mob("47-large-text", "", cls="big", raw=step(5) + gap(8) + '<div class="h2">What are you looking for?</div>' + gap(8) +
    radio("A partner", "Dating", True) + radio("Friends", "No dating") + radio("Both", ""), bottom=btn("Continue", lg=True, style="width:100%"))
mob("48-dutch-welcome", "", raw='<div class="row gap-2" style="color:var(--primary);font-weight:700;font-size:20px;padding-top:16px">' + I("heart") + " Love</div>" +
    '<div class="photo" style="height:300px;border-radius:24px;margin-top:20px"><div class="silhouette" style="left:32%;width:52%"></div><div class="silhouette" style="left:68%;width:52%;opacity:.8"></div></div>' +
    '<div class="h1" style="margin-top:24px">Daten zonder bedrijf ertussen.</div><p class="muted" style="margin-top:8px;font-size:15px">Echte, geverifieerde mensen bij jou in de buurt. Geen advertenties, geen betaalde boosts. We hopen dat je samen vertrekt.</p>',
    bottom=btn("Aan de slag", icon="chevron-right", lg=True, style="width:100%") + btn("Eerst rondkijken", "ghost", "eye", lg=True, style="width:100%;margin-top:6px"))

# ---------- 49 / 50 limit governance: vote and results ----------
def optgrid(cur, picks, cols=4):
    """the eleven deterministic proposals for one limit; picks = approved steps (0 = keep)"""
    cells = []
    for st in [0, -5, -4, -3, -2, -1, 1, 2, 3, 4, 5]:
        m = round(cur * 1000 * (100 + st) / 100)
        lab = "Keep" if st == 0 else f"{st:+d} %".replace("-", "−")
        shown = max(1, (m + 500) // 1000)
        on = st in picks
        sty = ("border:2px solid var(--primary);background:#fff1f2" if on else "border:1px solid var(--border)")
        tick = I("check", "width:12px;height:12px;color:var(--primary)") if on else ""
        cells.append(f'<div style="{sty};border-radius:10px;padding:6px 8px;{"grid-column:span 2;" if st == 0 else ""}">'
                     f'<div class="row between xs"><b>{lab}</b>{tick}</div><div style="font-weight:650;font-size:17px;line-height:1.2">{shown}</div><div class="xs muted">{m / 1000:.3f}</div></div>')
    return f'<div style="display:grid;grid-template-columns:repeat({cols},1fr);gap:6px">{"".join(cells)}</div>'

def quorum(pct, label="Turnout so far"):
    mark = '<i style="position:absolute;left:60%;top:-3px;bottom:-3px;width:2px;background:var(--foreground)"></i>'
    return (f'<div class="row between sm"><span>{label}</span><b>{pct} %</b></div>'
            f'<div class="progress" style="margin-top:6px;position:relative;overflow:visible">{mark}<i style="width:{pct}%"></i></div>'
            '<div class="row between xs muted" style="margin-top:4px"><span>48,210 verified people can vote</span><span>quorum 60 %</span></div>')

gv_period = card("Period 2 · March–April 2027", "calendar-clock",
                 '<div class="sm muted">Ballot closes in 12 days. Results apply from 1 May.</div>' + gap(10) + quorum(47))
gv_likes = card("Likes · now 12 a day", "heart",
                '<div class="xs muted" style="margin-bottom:8px">Approve every option you can live with. Stored as 12.360 since the last vote; the bold number is what you\'d get each day.</div>'
                + optgrid(12.36, {0, 1, 2}) + gap(8) + '<div class="xs muted">You approve <b>Keep</b>, <b>+1 %</b> and <b>+2 %</b>. Keep and +1 % stay at 12 a day; +2 % would make it 13.</div>',
                badge("Not cast yet", "outline"))
gv_unlocks = card("Profile unlocks · now 40 a day", "eye", optgrid(40, {0, -1}), badge("Cast", "secondary"))
gv_rest = card("Other limits", "scale",
               lrow(ic("flower-2", "#fff1f2", "#be123c"), "Roses · 1 a week", "Cast: Keep", badge("Cast", "secondary")) +
               lrow(ic("layers"), "Open conversations · 7 per mode", "Not cast yet", btn("Vote", "outline", style="height:30px;font-size:12px")) +
               lrow(ic("flag"), "Reports · 10 a day", "Not cast yet", btn("Vote", "outline", style="height:30px;font-size:12px")))
gv_rules = card("How this vote works", "info",
                '<div class="sm muted">One verified person, one vote per limit. The protocol writes the ballot: keep, or a change of up to 5 % either way. '
                'A limit changes only if 60 % of verified people vote on it. The most-approved option wins; ties go to the smaller change. Six votes a year. Nobody can vote for you.</div>')
gv_priv = alert("shield-check", "<b>Anonymous.</b> Your ballot proves you're one verified person, not which one. One ballot per limit, and it's final.")
web("49-gov-vote", "love.local · Limits and voting", "Vote on the limits", "The limits belong to the people who live with them",
    [gv_likes, gv_unlocks], [gv_period, gv_rest, gv_rules, gv_priv], btn("Cast ballot for Likes", icon="vote"), nav="settings")
mob("49-gov-vote", "Vote on the limits", [gv_period, gv_likes, gv_rest, gv_priv], nav="settings",
    bottom=btn("Cast ballot for Likes", icon="vote", lg=True, style="width:100%"))

def res(icon_, name, turnout, ok, outcome, sub):
    tag = (badge(I("circle-check", "width:12px;height:12px") + f"{turnout} %", "secondary") if ok
           else badge(I("circle-x", "width:12px;height:12px") + f"{turnout} %", "outline"))
    return lrow(ic(icon_), f"{name}: {outcome}", sub, tag)

gr_list = card("Period 1 · January–February 2027", "check-check",
               res("heart", "Likes", 63, True, "+3 %", "12.000 → 12.360 · still 12 a day") +
               res("eye", "Profile unlocks", 61, True, "keep", "40 a day") +
               res("flower-2", "Roses", 66, True, "+5 %", "1.000 → 1.050 · still 1 a week") +
               res("layers", "Open conversations", 58, False, "no change", "Quorum of 60 % not reached") +
               res("flag", "Reports", 52, False, "no change", "Quorum of 60 % not reached"))
bars = "".join(slider(l, f"{v} %", v) for l, v in [("+3 %", 48), ("+2 %", 44), ("Keep", 41), ("+5 %", 29), ("−1 %", 9)])
gr_likes = card("Likes: approvals", "chart-column", bars + '<div class="xs muted" style="margin-top:6px">Share of 30,372 ballots that approved each option. Others under 5 %.</div>')
gr_tally = card("Checked on this phone", "badge-check",
                lrow(ic("users-round", "#dcfce7", "var(--success)"), "Tally signed by 7 of 9 witnesses", "Root 4f1c…9b02") +
                lrow(ic("hash", "#dcfce7", "var(--success)"), "200 random ballots verified", "Proofs and nullifiers valid") +
                lrow(ic("terminal"), "Recompute it yourself", "lovectl gov tally 2027-1"))
gr_note = alert("info", "New values applied on 1 March. Votes are counted by every node the same way; the foundation can't change or veto them.")
web("50-gov-results", "love.local · Limits and voting", "Vote results", "Period 1 of 2027 · 48,210 verified people could vote",
    [gr_list, gr_likes], [gr_tally, gr_note], nav="settings")
mob("50-gov-results", "Vote results", [gr_list, gr_tally, gr_note], nav="settings")

# ---------- 51 / 52 testnet mode: synthetic identity and private test network ----------
tband = ('<div style="margin:0 -16px;padding:6px 16px;font-size:11px;font-weight:750;letter-spacing:.12em;color:rgb(28,25,23);'
         'background:repeating-linear-gradient(135deg,rgb(250,204,21) 0 12px,rgb(253,230,138) 12px 24px);display:flex;align-items:center;gap:6px">'
         + I("flask-conical", "width:13px;height:13px") + 'TEST NETWORK · made-up people only</div>')
lockrow = lambda t, sub: lrow(ic("lock"), t, sub, badge("Read-only", "outline"))
tn_who = card("Your test identity", "user-round",
              '<div class="row gap-3" style="align-items:center"><div style="width:52px;height:52px;border-radius:50%;flex:none;'
              'background:conic-gradient(#f9a8d4,#a5b4fc,#99f6e4,#fde68a,#f9a8d4)"></div><div class="grow"><div style="font-weight:700;font-size:18px">Mila Verhoeven</div>'
              '<div class="xs muted">Tag K7Q · name style: feminine</div></div>' + badge("TEST", "outline") + "</div>" + gap(10) +
              lockrow("First and last name", "Made up from your test key"))
tn_you = card("Everything else is yours to set", "sliders-horizontal",
              '<div class="xs muted">Birth date (18+ is still checked)</div><div class="input" style="color:var(--foreground);margin:4px 0 10px">' + I("cake", "color:var(--muted-foreground)") + '14 May 1996 · 30</div>'
              '<div class="xs muted">Where you are, for testing</div><div class="input" style="color:var(--foreground);margin:4px 0 10px">' + I("map-pin", "color:var(--muted-foreground)") + 'Lagos, Nigeria · simulated</div>'
              + toggle("Use generated avatars and sample films", "No real face needed", True))
tn_note = alert("info", "<b>Public test data,</b> wiped every 90 days. Don't share anything real.")
mob("51-testnet-identity", "Test identity", [tband, tn_who, tn_you, tn_note], nav="settings",
    bottom=btn("Start testing", icon="flask-conical", lg=True, style="width:100%"))

tn_net = card("Private test network", "qr-code", qr + gap(10) +
              '<div class="sm muted" style="text-align:center">Scan with another phone. Same Wi-Fi is enough, no internet needed.</div>',
              badge("devnet 9f2a", "outline"))
tn_peers = card("On this network", "users-round",
                lrow(ic("smartphone", "#fef9c3", "#854d0e"), "Mila Verhoeven · K7Q", "This phone") +
                lrow(ic("smartphone", "#fef9c3", "#854d0e"), "Daan Okafor · 3MZ", "Same Wi-Fi · direct", badge("Match", "secondary")) +
                lrow(ic("laptop"), "Laptop running loved", "Online while phones sleep", badge("Anchor", "outline")))
tn_back = card("", None, lrow(ic("globe"), "Public testnet", "Starts over in 41 days") +
               lrow(ic("heart", "#fff1f2", "#be123c"), "Your real Love account", "Hidden while testnet is on. Nothing crosses over."))
mob("52-testnet-network", "Test networks", [tband, tn_net, tn_peers], nav="settings",
    bottom=btn("Switch back to the real network", "outline", icon="log-out", lg=True, style="width:100%"))

print("generated")
