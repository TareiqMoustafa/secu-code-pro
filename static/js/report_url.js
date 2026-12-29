$("url").value = new URLSearchParams(location.search).get("url") || "";
$("form").onsubmit = async e => {
  e.preventDefault();
  $("btn").disabled = true;
  try {
    await api("/api/community/report", { body: { url: $("url").value, reason: $("reason").value, details: $("details").value } });
    $("msg").textContent = "وصلنا بلاغك، شكراً لك.";
    $("form").reset();
  } catch (err) {
    $("msg").textContent = err.message;
  } finally {
    $("btn").disabled = false;
  }
};
