    // =========================================================================
    // 走同源相对路径：由 Nginx 把 /login /api/ /add /scan /delete/ 反代到后端。
    // 这样不需要跨域、不需要把 5000 端口暴露到公网。
    // 本地直连调试时才临时改成 'http://127.0.0.1:5000'
    const API_BASE = '';
    // CSRF 防护：写操作必须带这个自定义头（跨站表单设不了；同源 fetch 可以）
    const XHR_HEADERS = { 'X-Requested-With': 'XMLHttpRequest' };
    // =========================================================================

    if (localStorage.getItem('isLogin') !== 'true') {
        window.location.href = window.plus ? 'login.html' : '/login.html';
    }

    if (window.plus) {
        let backCount = 0;
        plus.key.addEventListener('backbutton', function() {
            backCount++;
            if (backCount > 1) { plus.runtime.quit(); }
            else { showToast("再按一次退出应用"); setTimeout(() => { backCount = 0; }, 2000); }
        });
    }

    function showToast(msg, isError = false) {
        const toast = document.getElementById('toast');
        toast.querySelector('i').className = isError ? 'fas fa-exclamation-circle me-2 text-danger' : 'fas fa-check-circle me-2 text-success';
        document.getElementById('toastMsg').innerText = msg;
        toast.classList.add('show');
        setTimeout(() => toast.classList.remove('show'), 2000);
    }

    function logout() {
        if (confirm('确定要退出当前系统吗？')) {
            fetch(API_BASE + '/logout', { method: 'POST', headers: XHR_HEADERS, credentials: 'include' })
                .finally(() => {
                    localStorage.removeItem('isLogin');
                    window.location.href = window.plus ? 'login.html' : '/login.html';
                });
        }
    }

    function escapeCell(text) {
        // 只用 textContent 渲染，天然免疫 XSS，这里保留做兜底
        return text == null ? '' : String(text);
    }

    function buildRow(d) {
        const tr = document.createElement('tr');

        // 类型徽章
        const tdType = document.createElement('td');
        const badge = document.createElement('span');
        badge.className = 'badge ' + (d.device_type === '外网' ? 'bg-danger' : (d.device_type === '网关' ? 'bg-warning text-dark' : 'bg-secondary'));
        badge.textContent = escapeCell(d.device_type || '终端');
        tdType.appendChild(badge);
        tr.appendChild(tdType);

        // 设备信息
        const tdInfo = document.createElement('td');
        const nameDiv = document.createElement('div');
        nameDiv.className = 'device-name';
        nameDiv.textContent = escapeCell(d.device_name);
        const ipDiv = document.createElement('div');
        ipDiv.className = 'device-ip';
        ipDiv.textContent = escapeCell(d.ip_address);
        tdInfo.appendChild(nameDiv);
        tdInfo.appendChild(ipDiv);
        tr.appendChild(tdInfo);

        // 端口
        const tdPort = document.createElement('td');
        tdPort.className = 'hide-mobile';
        tdPort.textContent = (d.port > 0 ? String(d.port) : '-');
        tr.appendChild(tdPort);

        // 状态
        const tdStatus = document.createElement('td');
        const dot = document.createElement('span');
        dot.className = 'status-dot ' + (d.status === '在线' ? 'status-online' : 'status-offline');
        tdStatus.appendChild(dot);
        tdStatus.appendChild(document.createTextNode(d.status === '在线' ? ' 在线' : ' 离线'));
        tr.appendChild(tdStatus);

        // 内网探针列
        const tdLan = document.createElement('td');
        tdLan.className = 'hide-mobile';
        if (d.lan_ok === null || d.lan_ok === undefined) {
            tdLan.textContent = '—';
            tdLan.className += ' text-muted';
            tdLan.title = '未收到内网探针数据';
        } else {
            tdLan.textContent = d.lan_ok ? '✅ 通' : '❌ 不通';
            tdLan.className += d.lan_ok ? ' text-success' : ' text-danger';
            tdLan.title = (d.lan_reporter || '内网探针') + ' · ' + (d.lan_seen || '') +
                          (d.lan_latency ? ' · ' + d.lan_latency + 'ms' : '');
        }
        tr.appendChild(tdLan);

        // 操作
        const tdOp = document.createElement('td');
        tdOp.className = 'text-center';
        const btn = document.createElement('button');
        btn.className = 'btn btn-sm text-danger';
        btn.innerHTML = '<i class="fas fa-trash-alt"></i>';
        btn.addEventListener('click', () => delDevice(d.id));
        tdOp.appendChild(btn);
        tr.appendChild(tdOp);

        return tr;
    }

    // 首次登录必须改密：弹窗不可关闭，改完才能继续用
    function forcePasswordChange() {
        const modalEl = document.getElementById('pwdModal');
        if (!modalEl || !window.bootstrap) return;
        if (modalEl.dataset.forced === '1') return;
        modalEl.dataset.forced = '1';
        modalEl.setAttribute('data-bs-backdrop', 'static');
        modalEl.setAttribute('data-bs-keyboard', 'false');
        bootstrap.Modal.getOrCreateInstance(modalEl, { backdrop: 'static', keyboard: false }).show();
        showToast('首次登录，请先修改初始密码', true);
    }

    function fetchDevices() {
        fetch(API_BASE + '/api/devices', { headers: XHR_HEADERS, credentials: 'include' })
            .then(res => {
                if (res.status === 403) {
                    // 服务端要求改密（session.must_change）
                    forcePasswordChange();
                    throw new Error("需要先修改密码");
                }
                if (res.status === 401) {
                    localStorage.removeItem('isLogin');
                    window.location.href = window.plus ? 'login.html' : '/login.html';
                    throw new Error("登录过期");
                }
                return res.json();
            })
            .then(resData => {
                const rcaAlert = document.getElementById('rcaAlert');
                const rcaText = document.getElementById('rcaText');
                if (resData.diagnose) {
                    rcaAlert.style.display = 'block';
                    rcaText.textContent = resData.diagnose;
                    rcaAlert.className = 'rca-alert';
                    if (resData.diagnose.indexOf('✅') >= 0) { rcaAlert.classList.add('success'); }
                    else if (resData.diagnose.indexOf('⚠️') >= 0) { rcaAlert.classList.add('warning'); }
                }

                const tbody = document.getElementById('deviceTableBody');
                tbody.textContent = '';
                const devices = resData.devices || [];

                if (devices.length === 0) {
                    const tr = document.createElement('tr');
                    const td = document.createElement('td');
                    td.colSpan = 6;
                    td.className = 'text-center text-muted py-4';
                    td.textContent = '暂无设备';
                    tr.appendChild(td);
                    tbody.appendChild(tr);
                    return;
                }

                devices.forEach(d => tbody.appendChild(buildRow(d)));
                if (window.plus) { plus.webview.currentWebview().endPullToRefresh(); }
            })
            .catch(err => {
                console.error("Fetch Error:", err);
                if (err.message !== "登录过期") {
                    const tbody = document.getElementById('deviceTableBody');
                    tbody.textContent = '';
                    const tr = document.createElement('tr');
                    const td = document.createElement('td');
                    td.colSpan = 6;
                    td.className = 'text-center text-danger py-4';
                    td.textContent = '网络连接失败：请检查服务器状态';
                    tr.appendChild(td);
                    tbody.appendChild(tr);
                }
            });
    }

    document.getElementById('addForm').addEventListener('submit', function(e) {
        e.preventDefault();
        const data = new URLSearchParams();
        data.append('device_type', document.getElementById('deviceType').value);
        data.append('device_name', document.getElementById('deviceName').value);
        data.append('ip_address', document.getElementById('ipAddress').value);
        data.append('port', document.getElementById('port').value || 0);

        fetch(API_BASE + '/add', { method: 'POST', headers: XHR_HEADERS, body: data, credentials: 'include' })
            .then(res => res.json())
            .then(resData => {
                if (resData.status !== 'success') { return showToast(resData.msg || "保存失败", true); }
                document.getElementById('deviceName').value = '';
                document.getElementById('ipAddress').value = '';
                document.getElementById('port').value = '0';
                fetchDevices();
                showToast("保存成功");
            }).catch(() => showToast("保存失败", true));
    });

    function delDevice(id) {
        if (confirm('确定删除？')) {
            fetch(API_BASE + '/delete/' + id, { method: 'POST', headers: XHR_HEADERS, credentials: 'include' })
                .then(() => { fetchDevices(); showToast("已删除"); });
        }
    }

    function triggerScan() {
        const btn = document.getElementById('scanBtn');
        btn.innerHTML = '巡检中...';
        btn.disabled = true;
        fetch(API_BASE + '/scan', { method: 'POST', headers: XHR_HEADERS, credentials: 'include' })
            .then(() => {
                fetchDevices();
                btn.innerHTML = '<i class="fas fa-sync-alt me-1"></i>一键巡检';
                btn.disabled = false;
                showToast("巡检完成");
            }).catch(() => {
                btn.innerHTML = '<i class="fas fa-sync-alt me-1"></i>一键巡检';
                btn.disabled = false;
                showToast("巡检失败", true);
            });
    }

    function openPwdModal() { new bootstrap.Modal(document.getElementById('pwdModal')).show(); }

    function submitPwdChange() {
        const oldPwd = document.getElementById('oldPwd').value;
        const newPwd = document.getElementById('newPwd').value;
        if (!oldPwd || !newPwd) return showToast("请填写完整信息", true);
        const data = new URLSearchParams();
        data.append('old_password', oldPwd);
        data.append('new_password', newPwd);
        fetch(API_BASE + '/api/change_password', { method: 'POST', headers: XHR_HEADERS, body: data, credentials: 'include' })
            .then(res => res.json()).then(resData => {
                if (resData.status === 'success') {
                    localStorage.removeItem('mustChange');
                    bootstrap.Modal.getInstance(document.getElementById('pwdModal')).hide();
                    showToast("修改成功，重新登录");
                    setTimeout(() => { logout(); }, 1500);
                } else { showToast(resData.msg || "修改失败", true); }
            });
    }

    // ---------------- AI 诊断 ----------------
    function openAiConfig() {
        fetch(API_BASE + '/api/ai/config', { headers: XHR_HEADERS, credentials: 'include' })
            .then(r => r.json())
            .then(d => {
                document.getElementById('aiEnabled').checked = !!d.enabled;
                document.getElementById('aiBaseUrl').value = d.base_url || '';
                document.getElementById('aiModel').value = d.model || '';
                document.getElementById('aiApiKey').value = '';
                document.getElementById('aiKeyHint').textContent =
                    d.has_key ? '已配置（留空表示不修改）' : '尚未配置，填入后即可使用';
                new bootstrap.Modal(document.getElementById('aiModal')).show();
            })
            .catch(() => showToast('读取 AI 配置失败', true));
    }

    function saveAiConfig() {
        const payload = {
            enabled: document.getElementById('aiEnabled').checked,
            base_url: document.getElementById('aiBaseUrl').value.trim(),
            model: document.getElementById('aiModel').value.trim()
        };
        const key = document.getElementById('aiApiKey').value.trim();
        if (key) payload.api_key = key;

        fetch(API_BASE + '/api/ai/config', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
            credentials: 'include',
            body: JSON.stringify(payload)
        })
            .then(r => r.json())
            .then(d => {
                if (d.status !== 'success') return showToast(d.msg || '保存失败', true);
                bootstrap.Modal.getInstance(document.getElementById('aiModal')).hide();
                showToast('配置已保存，立即生效');
            })
            .catch(() => showToast('保存失败', true));
    }

    function runAiDiagnose() {
        const log = document.getElementById('aiLog').value.trim();
        if (!log) return showToast('请先粘贴日志', true);

        const btn = document.getElementById('aiBtn');
        const old = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '<i class="fas fa-circle-notch fa-spin me-1"></i>分析中...';

        fetch(API_BASE + '/api/ai/diagnose', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
            credentials: 'include',
            body: JSON.stringify({
                log: log,
                device: document.getElementById('aiDevice').value.trim()
            })
        })
            .then(r => r.json())
            .then(d => {
                btn.disabled = false;
                btn.innerHTML = old;
                if (d.status !== 'success') return showToast(d.msg || '诊断失败', true);

                document.getElementById('aiResult').style.display = 'block';
                document.getElementById('aiMeta').textContent =
                    '模型：' + (d.model || '-') +
                    (d.masked ? ' ｜ 已脱敏后发送' : '') +
                    (d.prompt_tokens ? ' ｜ tokens: ' + d.prompt_tokens + ' / ' + d.completion_tokens : '');
                // 只写 textContent，不解析 HTML，也不执行任何内容
                document.getElementById('aiText').textContent = d.advice;
                showToast('诊断完成');
            })
            .catch(() => {
                btn.disabled = false;
                btn.innerHTML = old;
                showToast('诊断失败，请检查网络或模型配置', true);
            });
    }

    // ---------------- 操作审计（D17） ----------------
    function auditCell(text, cls) {
        const td = document.createElement('td');
        if (cls) td.className = cls;
        td.textContent = text == null ? '' : String(text);   // 只用 textContent，不解析 HTML
        return td;
    }

    function fetchAudit() {
        const params = new URLSearchParams();
        const action = document.getElementById('auditAction').value;
        const method = document.getElementById('auditMethod').value;
        const q = document.getElementById('auditQ').value.trim();
        if (action) params.set('action', action);
        if (method) params.set('method', method);
        if (q) params.set('q', q);
        params.set('limit', '100');
        fetch(API_BASE + '/api/audit?' + params.toString(), { headers: XHR_HEADERS, credentials: 'include' })
            .then(r => r.json())
            .then(d => {
                if (d.status !== 'ok') return;
                const sel = document.getElementById('auditAction');
                if (sel.options.length <= 1 && d.actions) {
                    const cur = sel.value;
                    d.actions.forEach(a => {
                        const o = document.createElement('option');
                        o.value = a; o.textContent = a; sel.appendChild(o);
                    });
                    sel.value = cur;
                }
                document.getElementById('auditTotal').textContent = '共 ' + d.total + ' 条';
                const tb = document.getElementById('auditTableBody');
                tb.textContent = '';
                if (!d.items || !d.items.length) {
                    const tr = document.createElement('tr');
                    const td = document.createElement('td');
                    td.colSpan = 8; td.className = 'text-center text-muted py-3'; td.textContent = '暂无记录';
                    tr.appendChild(td); tb.appendChild(tr); return;
                }
                d.items.forEach(it => {
                    const tr = document.createElement('tr');
                    tr.appendChild(auditCell(it.created_at));
                    tr.appendChild(auditCell(it.action));
                    tr.appendChild(auditCell(it.method, 'hide-mobile'));
                    tr.appendChild(auditCell(it.path, 'hide-mobile'));
                    tr.appendChild(it.ok ? auditCell('成功', 'text-success') : auditCell('失败', 'text-danger'));
                    tr.appendChild(auditCell(it.duration_ms == null ? '-' : it.duration_ms + ' ms', 'hide-mobile'));
                    tr.appendChild(auditCell(it.ip || '-', 'hide-mobile'));
                    tr.appendChild(auditCell(it.detail || '-'));
                    tb.appendChild(tr);
                });
            })
            .catch(() => {});
    }

    if (localStorage.getItem('mustChange') === '1') {
        forcePasswordChange();
    }
    fetchDevices();
    fetchAudit();
    setInterval(fetchDevices, 10000);

    // ===== 2026-12-28 CSP 加固：内联 onclick 全部改为 addEventListener =====
    document.getElementById('pwdLink').addEventListener('click', function (e) { e.preventDefault(); openPwdModal(); });
    document.getElementById('logoutLink').addEventListener('click', function (e) { e.preventDefault(); logout(); });
    document.getElementById('scanBtn').addEventListener('click', triggerScan);
    document.getElementById('aiConfigBtn').addEventListener('click', openAiConfig);
    document.getElementById('aiBtn').addEventListener('click', runAiDiagnose);
    document.getElementById('auditQueryBtn').addEventListener('click', fetchAudit);
    document.getElementById('pwdSubmitBtn').addEventListener('click', submitPwdChange);
    document.getElementById('aiSaveBtn').addEventListener('click', saveAiConfig);
