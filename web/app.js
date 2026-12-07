import { decryptText, encryptText } from "./crypto.mjs";

const passwordInput = document.querySelector("#password");
const inputText = document.querySelector("#input-text");
const outputText = document.querySelector("#output-text");
const status = document.querySelector("#status");
const encryptButton = document.querySelector("#encrypt-button");
const decryptButton = document.querySelector("#decrypt-button");
const clearButton = document.querySelector("#clear-button");
const copyButton = document.querySelector("#copy-button");
const actionButtons = [encryptButton, decryptButton, clearButton];

function setStatus(message, isError = false) {
  status.textContent = message;
  status.dataset.error = String(isError);
}

async function run(operation, successMessage) {
  if (!passwordInput.value) {
    outputText.value = "";
    copyButton.disabled = true;
    setStatus("Saisis une phrase de passe.", true);
    passwordInput.focus();
    return;
  }

  actionButtons.forEach((button) => {
    button.disabled = true;
  });
  copyButton.disabled = true;
  outputText.value = "";
  setStatus("Traitement en cours…");

  try {
    outputText.value = await operation(inputText.value, passwordInput.value);
    copyButton.disabled = false;
    setStatus(successMessage);
  } catch (error) {
    if (error instanceof Error) {
      setStatus(error.message, true);
    } else {
      throw error;
    }
  } finally {
    actionButtons.forEach((button) => {
      button.disabled = false;
    });
  }
}

encryptButton.addEventListener("click", () => {
  void run(encryptText, "Texte chiffré.");
});

decryptButton.addEventListener("click", () => {
  void run(decryptText, "Texte déchiffré.");
});

clearButton.addEventListener("click", () => {
  passwordInput.value = "";
  inputText.value = "";
  outputText.value = "";
  copyButton.disabled = true;
  setStatus("Champs effacés.");
  passwordInput.focus();
});

copyButton.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(outputText.value);
    setStatus("Résultat copié.");
  } catch (error) {
    if (error instanceof Error) {
      setStatus("Impossible de copier le résultat. Sélectionne-le manuellement.", true);
    } else {
      throw error;
    }
  }
});
