// Paneli düzenli olarak yeniler. Bir "Kanıt" açıkken beklenir, okunan metin kapanmasın.
setInterval(() => {
  if (!document.querySelector("details[open]")) location.reload();
}, 5000);
