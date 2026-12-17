(function () {
  'use strict';

  var FILE = 'data/b.json';
  var started = false;
  var busy = false;

  function $(id) {
    return document.getElementById(id);
  }

  function showError(text) {
    var el = $('status');
    el.textContent = text;
    el.className = 'status error';
  }

  function decodeBase64(value, what) {
    var s = typeof value === 'string' ? value : '';
    if (!s || s.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(s)) {
      throw new Error(what + ' 不是合法的 base64（内容不打印）');
    }
    var bin = atob(s);
    if (btoa(bin) !== s) throw new Error(what + ' 不是规范的 base64（内容不打印）');
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function unlockFile(text, password) {
    var env;
    try {
      env = JSON.parse(text);
    } catch (e) {
      throw new Error('配置文件不是合法 JSON（内容不打印）');
    }
    if (!env || typeof env !== 'object' || Array.isArray(env)) {
      throw new Error('配置文件不是一个 JSON 对象（内容不打印）');
    }
    if (env.v !== 2) throw new Error('配置文件的版本不是 2（本页只认 2）');
    if (env.alg !== 'AES-256-GCM') throw new Error('配置文件的 alg 字段不是 AES-256-GCM（内容不打印）');
    if (env.kdf !== 'PBKDF2-SHA256') throw new Error('配置文件的 kdf 字段不是 PBKDF2-SHA256（内容不打印）');
    if (!Number.isInteger(env.iter) || env.iter <= 0) {
      throw new Error('配置文件的 iter 字段缺失或不是正整数（内容不打印）');
    }
    var salt = decodeBase64(env.salt, '配置文件的 salt');
    if (salt.length !== 16) {
      throw new Error('配置文件的 salt 解出来是 ' + salt.length + ' 字节，必须恰好 16 字节');
    }
    var iv = decodeBase64(env.iv, '配置文件的 iv');
    if (iv.length !== 12) {
      throw new Error('配置文件的 iv 解出来是 ' + iv.length + ' 字节，必须恰好 12 字节');
    }
    var ct = decodeBase64(env.ct, '配置文件的 ct');
    if (ct.length < 16) {
      throw new Error('配置文件的 ct 只有 ' + ct.length + ' 字节，连 16 字节的认证 tag 都不够');
    }

    var pwBytes = new TextEncoder().encode(typeof password === 'string' ? password : '');
    var baseKey = await crypto.subtle.importKey('raw', pwBytes, 'PBKDF2', false, ['deriveBits']);
    var keyBits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: salt, iterations: env.iter, hash: 'SHA-256' },
      baseKey,
      256,
    );
    var key = await crypto.subtle.importKey('raw', keyBits, { name: 'AES-GCM' }, false, ['decrypt']);
    var plain;
    try {
      plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, key, ct);
    } catch (e) {
      throw new Error('密码与文件不匹配');
    }
    return new TextDecoder().decode(plain);
  }

  async function start() {
    var password = $('password').value;
    try {
      if (!started) {
        var res = await fetch(FILE, { cache: 'no-store' });
        if (!res.ok) throw new Error('读不到 ' + FILE + '（HTTP ' + res.status + '）');
        var src = await unlockFile(await res.text(), password);
        new Function(src)();
        started = true;
      }
      globalThis.__entryStart(password);
    } catch (e) {
      showError(e && e.message ? e.message : String(e));
    }
  }

  $('unlock-form').addEventListener('submit', function () {
    if (busy) return;
    busy = true;
    start().then(
      function () { busy = false; },
      function () { busy = false; },
    );
  });
})();
