/* agent-bridge 接続ページ: コピーボタン（v21）と、フォームの2度送信の防止（v90: 同意画面など）。
   同一オリジンから配信する静的ファイル（CSP: script-src 'self'）。インラインのスクリプトやイベント属性は使わない。
   ボタンは HTML では hidden。このスクリプトが動いたときだけ表示する（JS が無効でもテキスト欄は読めて手でコピーできる）。 */
(function () {
  "use strict";
  function textOf(el) {
    return el.tagName === "TEXTAREA" || el.tagName === "INPUT" ? el.value : el.textContent;
  }
  // フォールバック: テキスト欄を選択して execCommand("copy")。テキスト欄でない要素は一時的なテキスト欄を使う
  function fallbackCopy(el, text) {
    var ta = el, temp = null;
    if (el.tagName !== "TEXTAREA") {
      temp = document.createElement("textarea");
      temp.value = text;
      temp.setAttribute("readonly", "");
      temp.style.position = "fixed";
      temp.style.top = "0";
      temp.style.opacity = "0";
      document.body.appendChild(temp);
      ta = temp;
    }
    var ok = false;
    try {
      ta.focus();
      ta.select();
      ta.setSelectionRange(0, text.length);
      ok = document.execCommand("copy");
    } catch (e) {
      ok = false;
    }
    if (temp) document.body.removeChild(temp);
    return ok;
  }
  function feedback(btn, ok) {
    if (!btn.dataset.label) btn.dataset.label = btn.textContent;
    // v85: 英語のページ（html lang="en"）では英語で返す
    var en = document.documentElement.lang === "en";
    btn.textContent = ok
      ? (en ? "Copied" : "コピーしました")
      : (en ? "Could not copy (press and hold to select)" : "コピーできませんでした（長押しで選択してください）");
    btn.classList.toggle("copied", ok);
    clearTimeout(btn._abTimer);
    btn._abTimer = setTimeout(function () {
      btn.textContent = btn.dataset.label;
      btn.classList.remove("copied");
    }, 2500);
  }
  function copy(btn) {
    var el = document.getElementById(btn.getAttribute("data-copy-target"));
    if (!el) return;
    var text = textOf(el);
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(
        function () { feedback(btn, true); },
        function () { feedback(btn, fallbackCopy(el, text)); }
      );
    } else {
      feedback(btn, fallbackCopy(el, text));
    }
  }
  // v90: POST のフォームは1回だけ送る（ボタンの2度押し・Enter の連打で同じ同意画面を2回送らない）。
  // 2回目の送信が始まるとブラウザは1回目の遷移（OAuth クライアントへの戻り）を捨てるため、接続が完了しなくなる。
  // 1回目の遷移が終わらないまま止まったときのために、20秒たったら押せる状態に戻す（サーバー側も2回目の送信を許可済みとして扱う）
  function guardForms() {
    var en = document.documentElement.lang === "en";
    document.addEventListener("submit", function (ev) {
      var f = ev.target;
      if (!f || (f.method || "").toLowerCase() !== "post") return;
      if (f.dataset.sending === "1") {
        ev.preventDefault();
        return;
      }
      f.dataset.sending = "1";
      var bs = f.querySelectorAll("button[type=submit], button:not([type])");
      for (var k = 0; k < bs.length; k++) {
        bs[k].dataset.label = bs[k].textContent;
        bs[k].textContent = en ? "Sending…" : "送信しています…";
        bs[k].setAttribute("aria-disabled", "true");
      }
      setTimeout(function () { reset(f); }, 20000);
    });
    function reset(f) {
      f.dataset.sending = "";
      var bs = f.querySelectorAll("button[aria-disabled=true]");
      for (var k = 0; k < bs.length; k++) {
        if (bs[k].dataset.label) bs[k].textContent = bs[k].dataset.label;
        bs[k].removeAttribute("aria-disabled");
      }
    }
    // 戻るでこのページに戻ってきたとき（bfcache から復元されたとき）は押せる状態に戻す
    window.addEventListener("pageshow", function (ev) {
      if (!ev.persisted) return;
      var fs = document.querySelectorAll("form[data-sending='1']");
      for (var k = 0; k < fs.length; k++) reset(fs[k]);
    });
  }
  guardForms();
  var buttons = document.querySelectorAll("button[data-copy-target]");
  for (var i = 0; i < buttons.length; i++) {
    (function (b) {
      b.hidden = false;
      b.addEventListener("click", function () { copy(b); });
    })(buttons[i]);
  }
})();
