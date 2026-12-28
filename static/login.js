    // =========================================================================
    // 同源相对路径：由 Nginx 反代 /login 到后端，不再直连 :5000
    const API_BASE = '';
    // =========================================================================

    if (localStorage.getItem('isLogin') === 'true') {
        window.location.href = window.plus ? 'index.html' : '/';
    }

    document.getElementById('loginForm').addEventListener('submit', function(e) {
        e.preventDefault();
        const pwd = document.getElementById('password').value;
        const btn = document.getElementById('submitBtn');
        btn.disabled = true;
        btn.innerHTML = '<i class="fas fa-circle-notch fa-spin me-2"></i> 验证中...';

        const data = new URLSearchParams();
        data.append('password', pwd);

        fetch(API_BASE + '/login', {
            method: 'POST',
            body: data,
            headers: { 'X-Requested-With': 'XMLHttpRequest' },
            credentials: 'include'
        })
        .then(res => res.json())
        .then(resData => {
            if (resData.status === 'success') {
                localStorage.setItem('isLogin', 'true');
                // 首次登录（初始密码还没改过）：带上标记，让首页强制弹改密框
                if (resData.must_change) {
                    localStorage.setItem('mustChange', '1');
                } else {
                    localStorage.removeItem('mustChange');
                }
                window.location.href = window.plus ? 'index.html' : '/';
            } else {
                alert(resData.msg || '密码错误！');
                btn.disabled = false;
                btn.innerHTML = '安全登录';
            }
        }).catch(() => {
            alert("网络异常！请检查手机网络或服务器状态");
            btn.disabled = false;
            btn.innerHTML = '安全登录';
        });
    });
