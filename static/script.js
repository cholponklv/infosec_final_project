// Update the live part of the page every 5 seconds without reloading the page.
const live = document.getElementById("live");

async function refresh() {
  // Keep the current filters, search text and page number.
  const url = new URL(window.location.href);
  url.searchParams.set("live", "1");

  try {
    const response = await fetch(url, { cache: "no-store" });
    if (response.redirected) {
      window.location.reload(); // The session has ended: show the login page.
      return;
    }
    if (response.ok) {
      const data = await response.json();
      live.innerHTML = data.html; // Django has already escaped the data.
    }
  } catch (error) {
    console.log("The server is not available:", error);
  }
  setTimeout(refresh, 5000);
}

if (live) {
  setTimeout(refresh, 5000);
}
