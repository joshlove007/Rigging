// The framed "You're signed out" page (Auth/FramedSignIn.cs): once the person has signed in elsewhere, load the page
// they were on. It asks for the overview without following redirects: signed out that's a redirect to sign-in, which
// changes nothing. The page they were on isn't asked itself, since it may redirect when signed in too (/wire does).
// Asked when they come back to this tab, and every few seconds for a while after they open sign-in, for a sign-in in a
// window beside this one.
const back = document.getElementById("rg-carry-on");
const opener = document.querySelector('a[target="_blank"]');
let asking = false;
let timer;

async function carryOn() {
  if (asking || document.visibilityState !== "visible") {
    return;
  }

  asking = true;
  try {
    const answer = await fetch("/", { redirect: "manual", cache: "no-store", credentials: "same-origin" });
    if (answer.ok) {
      clearInterval(timer);
      location.replace(back.href);
      return;
    }
  } catch {
    // Offline for a moment: asked again next time.
  }

  asking = false;
}

opener?.addEventListener("click", () => {
  clearInterval(timer);
  const until = Date.now() + 10 * 60 * 1000;
  timer = setInterval(() => (Date.now() > until ? clearInterval(timer) : carryOn()), 3000);
});
document.addEventListener("visibilitychange", carryOn);
window.addEventListener("focus", carryOn);
