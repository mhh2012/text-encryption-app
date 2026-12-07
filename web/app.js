import {
  decryptText,
  deriveRoomAccessToken,
  encryptText,
  hashRoomAccessToken,
} from "./crypto.mjs";

const CONFIG_STORAGE_KEY = "text-encryption-app.supabase-config.v1";
const MAX_HISTORY = 100;
const ROOM_ID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const setupPanel = document.querySelector("#setup-panel");
const roomPanel = document.querySelector("#room-panel");
const chatPanel = document.querySelector("#chat-panel");
const settingsForm = document.querySelector("#settings-form");
const supabaseUrlInput = document.querySelector("#supabase-url");
const supabaseKeyInput = document.querySelector("#supabase-key");
const settingsStatus = document.querySelector("#settings-status");
const displayNameInput = document.querySelector("#display-name");
const roomIdInput = document.querySelector("#room-id");
const roomPassphraseInput = document.querySelector("#room-passphrase");
const createRoomButton = document.querySelector("#create-room-button");
const joinRoomButton = document.querySelector("#join-room-button");
const roomStatus = document.querySelector("#room-status");
const activeRoomId = document.querySelector("#active-room-id");
const messages = document.querySelector("#messages");
const chatStatus = document.querySelector("#chat-status");
const messageForm = document.querySelector("#message-form");
const messageInput = document.querySelector("#message-input");
const sendButton = document.querySelector("#send-button");
const copyRoomButton = document.querySelector("#copy-room-button");
const leaveRoomButton = document.querySelector("#leave-room-button");

let supabaseConfig = null;
let activeRoom = null;

function setStatus(element, message, isError = false) {
  element.textContent = message;
  element.dataset.error = String(isError);
}

function loadSavedConfiguration() {
  const saved = localStorage.getItem(CONFIG_STORAGE_KEY);
  if (!saved) {
    return null;
  }

  const config = JSON.parse(saved);
  if (
    typeof config.url !== "string" ||
    typeof config.key !== "string" ||
    !config.url ||
    !config.key ||
    isPrivilegedKey(config.key)
  ) {
    throw new Error("La configuration Supabase enregistrée est invalide.");
  }
  supabaseUrlInput.value = config.url;
  supabaseKeyInput.value = config.key;
  return config;
}

try {
  supabaseConfig = loadSavedConfiguration();
  if (supabaseConfig) {
    setStatus(settingsStatus, "Configuration chargée depuis ce navigateur.");
  }
} catch (error) {
  if (error instanceof Error) {
    setStatus(settingsStatus, error.message, true);
  } else {
    throw error;
  }
}

function validateConfiguration() {
  let url;
  try {
    url = new URL(supabaseUrlInput.value.trim());
  } catch (error) {
    if (error instanceof TypeError) {
      throw new Error("Saisis une URL Supabase valide.", { cause: error });
    }
    throw error;
  }

  const isLocal = url.hostname === "localhost" || url.hostname === "127.0.0.1";
  if (url.protocol !== "https:" && !(isLocal && url.protocol === "http:")) {
    throw new Error("L’URL Supabase doit utiliser HTTPS.");
  }

  const key = supabaseKeyInput.value.trim();
  if (!key) {
    throw new Error("Saisis la clé publishable Supabase.");
  }
  if (isPrivilegedKey(key)) {
    throw new Error("N’utilise pas une clé secrète ou service_role dans le navigateur.");
  }

  return { url: url.toString().replace(/\/$/, ""), key };
}

function isPrivilegedKey(key) {
  if (key.startsWith("sb_secret_") || key.toLowerCase().includes("service_role")) {
    return true;
  }
  const payloadSegment = key.split(".")[1];
  if (!payloadSegment) {
    return false;
  }
  try {
    const base64 = payloadSegment
      .replace(/-/g, "+")
      .replace(/_/g, "/")
      .padEnd(Math.ceil(payloadSegment.length / 4) * 4, "=");
    return JSON.parse(atob(base64)).role === "service_role";
  } catch (error) {
    if (error instanceof DOMException || error instanceof SyntaxError) {
      return false;
    }
    throw error;
  }
}

settingsForm.addEventListener("submit", (event) => {
  event.preventDefault();
  try {
    const config = validateConfiguration();
    localStorage.setItem(CONFIG_STORAGE_KEY, JSON.stringify(config));
    supabaseConfig = config;
    setStatus(settingsStatus, "Configuration enregistrée dans ce navigateur.");
  } catch (error) {
    if (error instanceof Error) {
      setStatus(settingsStatus, error.message, true);
    } else {
      throw error;
    }
  }
});

async function createSupabaseClient(accessToken) {
  if (!supabaseConfig) {
    throw new Error("Enregistre d’abord la configuration Supabase.");
  }
  const { createClient } = await import(
    "https://esm.sh/@supabase/supabase-js@2.91.0"
  );
  return createClient(supabaseConfig.url, supabaseConfig.key, {
    global: {
      headers: { "x-room-token": accessToken },
    },
  });
}

function getRoomInputs() {
  const nickname = displayNameInput.value.trim();
  const password = roomPassphraseInput.value;
  if (!nickname || nickname.length > 32) {
    throw new Error("Saisis un pseudo de 1 à 32 caractères.");
  }
  if (password.length < 16) {
    throw new Error("La phrase secrète doit contenir au moins 16 caractères.");
  }
  return { nickname, password };
}

function setRoomButtonsDisabled(disabled) {
  createRoomButton.disabled = disabled;
  joinRoomButton.disabled = disabled;
}

async function createRoom() {
  setRoomButtonsDisabled(true);
  setStatus(roomStatus, "Création du salon…");
  try {
    if (!supabaseConfig) {
      throw new Error("Enregistre d’abord la configuration Supabase.");
    }
    const { nickname, password } = getRoomInputs();
    const roomId = crypto.randomUUID();
    const accessToken = await deriveRoomAccessToken(password, roomId);
    const accessTokenHash = await hashRoomAccessToken(accessToken);
    const client = await createSupabaseClient(accessToken);
    const { data, error } = await client
      .from("chat_rooms")
      .insert({ room_id: roomId, access_token_hash: accessTokenHash })
      .select("room_id")
      .single();
    if (error) {
      throw new Error(`Impossible de créer le salon : ${error.message}`);
    }
    roomIdInput.value = data.room_id;
    await connectToRoom(client, data.room_id, password, nickname);
  } catch (error) {
    if (error instanceof Error) {
      setStatus(roomStatus, error.message, true);
    } else {
      throw error;
    }
  } finally {
    setRoomButtonsDisabled(false);
  }
}

async function joinRoom() {
  setRoomButtonsDisabled(true);
  setStatus(roomStatus, "Connexion au salon…");
  try {
    if (!supabaseConfig) {
      throw new Error("Enregistre d’abord la configuration Supabase.");
    }
    const { nickname, password } = getRoomInputs();
    const roomId = roomIdInput.value.trim();
    if (!ROOM_ID_PATTERN.test(roomId)) {
      throw new Error("Saisis un code de salon valide.");
    }
    const accessToken = await deriveRoomAccessToken(password, roomId);
    const client = await createSupabaseClient(accessToken);
    const { data, error } = await client
      .from("chat_rooms")
      .select("room_id")
      .eq("room_id", roomId)
      .maybeSingle();
    if (error) {
      throw new Error(`Impossible de vérifier le salon : ${error.message}`);
    }
    if (!data) {
      throw new Error("Salon introuvable ou phrase secrète incorrecte.");
    }
    await connectToRoom(client, data.room_id, password, nickname);
  } catch (error) {
    if (error instanceof Error) {
      setStatus(roomStatus, error.message, true);
    } else {
      throw error;
    }
  } finally {
    setRoomButtonsDisabled(false);
  }
}

async function connectToRoom(client, roomId, password, nickname) {
  const state = {
    client,
    roomId,
    password,
    nickname,
    senderId: crypto.randomUUID(),
    channel: null,
    seenMessageIds: new Set(),
    syncPromise: null,
    ready: false,
  };
  const channel = client.channel(`chat:${roomId}`, {
    config: {
      private: false,
      broadcast: { self: false, ack: true },
    },
  });
  state.channel = channel;
  activeRoom = state;
  channel.on("broadcast", { event: "message" }, ({ payload }) => {
    if (!payload || payload.room_id !== roomId) {
      return;
    }
    void addMessage(state, payload).catch((error) => {
      if (error instanceof Error) {
        setStatus(chatStatus, error.message, true);
      } else {
        throw error;
      }
    });
  });

  let subscribed = false;
  let timeoutId;
  try {
    await new Promise((resolve, reject) => {
      timeoutId = setTimeout(() => {
        reject(new Error("Délai dépassé lors de la connexion au salon."));
      }, 20_000);
      channel.subscribe((status) => {
        if (status === "SUBSCRIBED") {
          if (!subscribed) {
            subscribed = true;
            clearTimeout(timeoutId);
            resolve();
          } else if (state.ready) {
            void syncHistory(state).catch((error) => {
              if (error instanceof Error) {
                setStatus(chatStatus, error.message, true);
              } else {
                throw error;
              }
            });
          }
        } else if (
          status === "CHANNEL_ERROR" ||
          status === "TIMED_OUT" ||
          status === "CLOSED"
        ) {
          const error = new Error(
            "Connexion au direct impossible. Vérifie que les canaux publics sont activés dans Supabase.",
          );
          if (!subscribed) {
            clearTimeout(timeoutId);
            reject(error);
          } else {
            setStatus(chatStatus, error.message, true);
          }
        }
      });
    });
  } catch (error) {
    activeRoom = null;
    await client.removeChannel(channel);
    throw error;
  }

  state.ready = true;
  setupPanel.hidden = true;
  roomPanel.hidden = true;
  chatPanel.hidden = false;
  activeRoomId.textContent = roomId;
  messages.replaceChildren();
  setStatus(chatStatus, "Chargement de l’historique…");
  try {
    await syncHistory(state);
    roomPassphraseInput.value = "";
    messageInput.focus();
    setStatus(chatStatus, "Connecté. Les nouveaux messages seront chiffrés avant l’envoi.");
  } catch (error) {
    await leaveRoom();
    throw error;
  }
}

async function syncHistory(state) {
  if (state.syncPromise) {
    return state.syncPromise;
  }
  state.syncPromise = (async () => {
    const { data, error } = await state.client
      .from("chat_messages")
      .select("id, room_id, ciphertext, created_at")
      .eq("room_id", state.roomId)
      .order("id", { ascending: false })
      .limit(MAX_HISTORY);
    if (error) {
      throw new Error(`Impossible de charger l’historique : ${error.message}`);
    }
    for (const message of (data || []).reverse()) {
      await addMessage(state, message);
    }
  })();
  try {
    await state.syncPromise;
  } finally {
    state.syncPromise = null;
  }
}

async function addMessage(state, record) {
  if (activeRoom !== state || !record || record.room_id !== state.roomId) {
    return;
  }
  const messageId = String(record.id);
  if (!/^\d+$/.test(messageId) || state.seenMessageIds.has(messageId)) {
    return;
  }

  let decoded;
  try {
    decoded = JSON.parse(await decryptText(record.ciphertext, state.password));
  } catch (error) {
    if (error instanceof Error) {
      setStatus(chatStatus, "Un message invalide ou non déchiffrable a été ignoré.", true);
      return;
    }
    throw error;
  }
  if (
    !decoded ||
    typeof decoded !== "object" ||
    typeof decoded.body !== "string" ||
    decoded.body.length > 4000 ||
    typeof decoded.nickname !== "string" ||
    !decoded.nickname ||
    decoded.nickname.length > 32 ||
    typeof decoded.senderId !== "string"
  ) {
    setStatus(chatStatus, "Un message mal formé a été ignoré.", true);
    return;
  }

  state.seenMessageIds.add(messageId);
  const article = document.createElement("article");
  article.className = "message";
  if (decoded.senderId === state.senderId) {
    article.classList.add("message-own");
  }

  const header = document.createElement("div");
  header.className = "message-header";
  const author = document.createElement("strong");
  author.textContent = decoded.nickname.slice(0, 32);
  const time = document.createElement("time");
  const date = new Date(record.created_at);
  if (!Number.isNaN(date.getTime())) {
    time.dateTime = date.toISOString();
    time.textContent = new Intl.DateTimeFormat("fr-FR", {
      hour: "2-digit",
      minute: "2-digit",
    }).format(date);
  }
  header.append(author, time);

  const body = document.createElement("p");
  body.textContent = decoded.body;
  article.append(header, body);
  messages.append(article);
  messages.scrollTop = messages.scrollHeight;
}

async function sendMessage(event) {
  event.preventDefault();
  const state = activeRoom;
  const body = messageInput.value;
  if (!state || !body.trim()) {
    return;
  }

  sendButton.disabled = true;
  setStatus(chatStatus, "Envoi du message…");
  try {
    const ciphertext = await encryptText(
      JSON.stringify({
        nickname: state.nickname,
        body,
        senderId: state.senderId,
      }),
      state.password,
    );
    const { data, error } = await state.client
      .from("chat_messages")
      .insert({ room_id: state.roomId, ciphertext })
      .select("id, room_id, ciphertext, created_at")
      .single();
    if (error) {
      throw new Error(`Impossible d’enregistrer le message : ${error.message}`);
    }

    messageInput.value = "";
    await addMessage(state, data);
    const broadcastStatus = await state.channel.send({
      type: "broadcast",
      event: "message",
      payload: data,
    });
    if (broadcastStatus !== "ok") {
      setStatus(
        chatStatus,
        "Message enregistré. Le direct est indisponible; les autres le verront à leur reconnexion.",
        true,
      );
    } else {
      setStatus(chatStatus, "Message envoyé.");
    }
  } catch (error) {
    if (error instanceof Error) {
      setStatus(chatStatus, error.message, true);
    } else {
      throw error;
    }
  } finally {
    sendButton.disabled = false;
    messageInput.focus();
  }
}

async function copyRoomCode() {
  if (!activeRoom) {
    return;
  }
  try {
    await navigator.clipboard.writeText(activeRoom.roomId);
    setStatus(chatStatus, "Code du salon copié.");
  } catch (error) {
    if (error instanceof Error) {
      setStatus(chatStatus, "Copie impossible; sélectionne le code manuellement.", true);
    } else {
      throw error;
    }
  }
}

async function leaveRoom() {
  const state = activeRoom;
  activeRoom = null;
  if (state) {
    await state.client.removeChannel(state.channel);
  }
  chatPanel.hidden = true;
  setupPanel.hidden = false;
  roomPanel.hidden = false;
  messages.replaceChildren();
  roomPassphraseInput.value = "";
  messageInput.value = "";
  setStatus(roomStatus, "Tu as quitté le salon.");
}

createRoomButton.addEventListener("click", () => {
  void createRoom();
});
joinRoomButton.addEventListener("click", () => {
  void joinRoom();
});
messageForm.addEventListener("submit", (event) => {
  void sendMessage(event);
});
copyRoomButton.addEventListener("click", () => {
  void copyRoomCode();
});
leaveRoomButton.addEventListener("click", () => {
  void leaveRoom();
});
