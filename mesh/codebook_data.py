"""Shared dictionary data, version 1 (dictionary and codebook travel together, signed, with the normal update).
The training text is small on purpose: a few kB per language. A real gain on free text needs a larger real corpus (docs/CODEBOOK.md)."""

KEYS = ["type", "rid", "nr", "end", "t", "promised", "bytes", "text", "node", "service", "path", "receipt", "ref", "amount",
        "account", "list", "id", "name", "price", "kind", "kbit", "rtt_ms", "links", "to", "cards", "recs", "entries", "idx",
        "ttl", "at", "cert", "certs", "revokes", "nonce", "os", "hops", "seq", "time", "direction", "peer", "peer_id", "state",
        "x", "sb", "sig", "exit", "active", "services", "title", "folder", "gift", "url", "q", "n", "card", "alias", "fee"]
WORDS = ["data", "reply", "ping", "pong", "offers", "addresses", "names", "ledger", "invoice", "payment", "stored", "error", "relay",
         "page", "dest", "names_query", "names_reply", "addr_query", "addr_reply", "own_ask", "own_grant", "own_done", "own_sync",
         "message", "web", "call", "wifi", "bluetooth", "internet", "cellular", "satellite", "radio", "cable", "nearby", "out", "in",
         "received", "delivered", "in_transit", "outbox"]
PHRASES = {
    "de": ["Hallo, wie geht es dir?", "Guten Morgen", "Guten Abend, bis sp\u00e4ter", "Danke vielen Dank", "Ich bin gleich da",
           "Wo bist du gerade?", "Ist alles in Ordnung bei dir?", "Ich habe die Zahlung erhalten", "Bitte schick mir die Adresse",
           "Das passt mir gut, bis morgen", "Wir treffen uns um sechs Uhr", "Ich rufe dich sp\u00e4ter an", "Kein Problem, melde dich"],
    "en": ["Hello, how are you?", "Good morning", "Good evening, see you later", "Thank you very much", "I will be there soon",
           "Where are you right now?", "Is everything all right with you?", "I received the payment", "Please send me the address",
           "That works for me, see you tomorrow", "We meet at six o'clock", "I will call you later", "No problem, let me know"],
    "fr": ["Bonjour, comment vas-tu ?", "Bonjour à tous", "Bonsoir, à plus tard", "Merci beaucoup", "J'arrive tout de suite",
           "Où es-tu en ce moment ?", "Tout va bien chez toi ?", "J'ai bien reçu le paiement", "Envoie-moi l'adresse, s'il te plaît",
           "Ça me va, à demain", "On se retrouve à six heures", "Je t'appelle plus tard", "Pas de problème, tiens-moi au courant"],
    "it": ["Ciao, come stai?", "Buongiorno", "Buonasera, a più tardi", "Grazie mille", "Arrivo subito",
           "Dove sei adesso?", "Va tutto bene da te?", "Ho ricevuto il pagamento", "Mandami l'indirizzo, per favore",
           "Va bene per me, a domani", "Ci vediamo alle sei", "Ti chiamo più tardi", "Nessun problema, fammi sapere"],
    "es": ["Hola, ¿cómo estás?", "Buenos días", "Buenas noches, hasta luego", "Muchas gracias", "Llego enseguida",
           "¿Dónde estás ahora?", "¿Todo bien por ahí?", "He recibido el pago", "Mándame la dirección, por favor",
           "Me viene bien, hasta mañana", "Quedamos a las seis", "Te llamo más tarde", "Sin problema, avísame"],
}
