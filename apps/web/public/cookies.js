// Cookie consent banner. Essential cookies (login/session, security,
// theme) always run; non-essential cookies (e.g. analytics) are only
// used with consent. No non-essential scripts exist yet — future ones
// must check window.vvCookieConsent === "accepted" before loading.
(function () {
  var NAME = "vv_cookie_consent";
  var MAX_AGE = 180 * 24 * 60 * 60; // 180 days, seconds

  function readChoice() {
    var match = document.cookie.match(
      new RegExp("(?:^|; )" + NAME + "=(accepted|rejected)(?:;|$)"),
    );
    return match ? match[1] : null;
  }

  function saveChoice(choice) {
    var cookie =
      NAME + "=" + choice + "; Max-Age=" + MAX_AGE + "; Path=/; SameSite=Lax";
    if (location.protocol === "https:") cookie += "; Secure";
    document.cookie = cookie;
    applyChoice(choice);
  }

  function applyChoice(choice) {
    window.vvCookieConsent = choice;
    document.documentElement.dataset.cookieConsent = choice || "";
    document.dispatchEvent(
      new CustomEvent("vv:cookie-consent", { detail: { choice: choice } }),
    );
  }

  var banner = null;

  function hideBanner() {
    if (banner) banner.remove();
    banner = null;
  }

  function showBanner() {
    if (banner) return;
    banner = document.createElement("section");
    banner.className = "cookie-banner";
    banner.setAttribute("role", "region");
    banner.setAttribute("aria-label", "Cookie consent");

    var text = document.createElement("p");
    text.textContent =
      "We use essential cookies for login, security and theme. " +
      "Non-essential cookies (such as analytics) are only used with your consent.";
    var privacy = document.createElement("a");
    privacy.href = "/privacy.html";
    privacy.textContent = "Privacy";
    text.append(" ", privacy);

    var actions = document.createElement("div");
    actions.className = "cookie-actions";
    [
      ["Reject non-essential", "rejected"],
      ["Accept non-essential", "accepted"],
    ].forEach(function (pair) {
      var button = document.createElement("button");
      button.type = "button";
      button.textContent = pair[0];
      button.addEventListener("click", function () {
        saveChoice(pair[1]);
        hideBanner();
      });
      actions.append(button);
    });

    banner.append(text, actions);
    document.body.append(banner);
  }

  window.vvOpenCookieSettings = showBanner;
  document.addEventListener("click", function (event) {
    if (event.target.closest("[data-cookie-settings]")) showBanner();
  });

  var choice = readChoice();
  applyChoice(choice);
  if (!choice) showBanner();
})();
