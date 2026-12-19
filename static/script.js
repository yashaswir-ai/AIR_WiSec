document.addEventListener('DOMContentLoaded', function () {
    const logBox = document.getElementById('log-box');
    const startButton = document.getElementById('start-monitoring-btn');
    const stopButton = document.getElementById('stop-monitoring-btn');
    const routerCredentialsPopup = document.getElementById('router-credentials-popup');
    const changePasswordPopup = document.getElementById('change-password-popup');
    const keywordManagerPopup = document.getElementById('keyword-manager-popup');
    const editKeywordPopup = document.getElementById('edit-keyword-popup');
    const closeBtns = document.querySelectorAll('.close-btn');
    const saveRouterCredentialsBtn = document.getElementById('save-router-credentials-btn');
    const clearLogsBtn = document.getElementById('clear-logs-btn');
    const securitySwitch = document.getElementById('security-switch');
    const confirmChangePasswordBtn = document.getElementById('confirm-change-password-btn');
    const generatePasswordBtn = document.getElementById('generate-password-btn');
    const newWifiPasswordInput = document.getElementById('new-wifi-password-input');
    const securityStatusText = document.getElementById('security-status-text');

    // Keyword Manager Elements
    const keywordManagerBtn = document.getElementById('keyword-manager-btn');
    const keywordList = document.getElementById('keyword-list');
    const newKeywordInput = document.getElementById('new-keyword-input');
    const addKeywordBtn = document.getElementById('add-keyword-btn');
    const clearKeywordsBtn = document.getElementById('clear-keywords-btn');
    const editKeywordId = document.getElementById('edit-keyword-id');
    const editKeywordInput = document.getElementById('edit-keyword-input');
    const saveKeywordBtn = document.getElementById('save-keyword-btn');

    // --- VISUALIZATION SETUP ---

    // 1. Chart.js Setup
    const ctx = document.getElementById('attackGraph').getContext('2d');
    const attackGraph = new Chart(ctx, {
        type: 'line',
        data: {
            labels: Array(20).fill(''),
            datasets: [{
                label: 'Packets Per Second',
                data: Array(20).fill(0),
                borderColor: '#00ff9d',
                backgroundColor: 'rgba(0, 255, 157, 0.1)',
                borderWidth: 2,
                tension: 0.4,
                fill: true,
                pointRadius: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            animation: { duration: 0 },
            scales: {
                y: {
                    beginAtZero: true,
                    // Dynamic max - will be updated based on data
                    grid: { color: '#333' },
                    ticks: { color: '#00ff9d' }
                },
                x: {
                    grid: { display: false },
                    ticks: { display: false }
                }
            },
            plugins: {
                legend: { display: false }
            }
        }
    });

    // 2. Audio Context for Siren
    let audioCtx;
    let oscillator;
    let isAlarmPlaying = false;

    function playAlarm() {
        if (isAlarmPlaying) return;
        if (!audioCtx) audioCtx = new (window.AudioContext || window.webkitAudioContext)();

        oscillator = audioCtx.createOscillator();
        const gainNode = audioCtx.createGain();

        oscillator.type = 'sawtooth';
        oscillator.frequency.setValueAtTime(440, audioCtx.currentTime); // A4
        oscillator.frequency.linearRampToValueAtTime(880, audioCtx.currentTime + 0.5); // Ramp up

        // Siren effect LFO
        const lfo = audioCtx.createOscillator();
        lfo.type = 'sine';
        lfo.frequency.value = 2; // 2Hz siren
        const lfoGain = audioCtx.createGain();
        lfoGain.gain.value = 200;
        lfo.connect(lfoGain);
        lfoGain.connect(oscillator.frequency);
        lfo.start();

        oscillator.connect(gainNode);
        gainNode.connect(audioCtx.destination);

        gainNode.gain.setValueAtTime(0.1, audioCtx.currentTime); // Low volume

        oscillator.start();
        isAlarmPlaying = true;
    }

    function stopAlarm() {
        if (oscillator) {
            oscillator.stop();
            oscillator.disconnect();
            oscillator = null;
        }
        isAlarmPlaying = false;
    }

    // Request notification permission on page load
    if (Notification.permission !== "granted") {
        Notification.requestPermission();
    }

    // Global state for current router
    let currentRouterData = null;

    function displayRouterInfo(router) {
        currentRouterData = router; // Update global state

        const controlEssid = document.getElementById('control-essid');
        const controlIpRow = document.getElementById('control-ip-row');
        const controlIp = document.getElementById('control-ip');
        const controlUserRow = document.getElementById('control-user-row');
        const controlUser = document.getElementById('control-user');
        const controlStatus = document.getElementById('control-status');
        const controlMessage = document.getElementById('control-message');

        // Buttons
        const addBtn = document.getElementById('add-current-router-btn');
        const changePwBtn = document.getElementById('change-wifi-password-btn');
        const editBtn = document.getElementById('edit-current-router-btn');
        const deleteBtn = document.getElementById('delete-current-router-btn');

        if (router) {
            controlEssid.textContent = router.essid;
            controlEssid.style.color = 'var(--accent-color)';

            controlIpRow.style.display = 'block';
            controlIp.textContent = router.router_ip;

            controlUserRow.style.display = 'block';
            controlUser.textContent = router.username;

            const controlWifiPassRow = document.getElementById('control-wifi-pass-row');
            const controlWifiPass = document.getElementById('control-wifi-pass');

            if (router.wifi_password) {
                controlWifiPassRow.style.display = 'block';
                controlWifiPass.textContent = router.wifi_password;
            } else {
                controlWifiPassRow.style.display = 'none';
            }

            controlStatus.textContent = router.has_control ? 'GRANTED' : 'DENIED';
            controlStatus.className = `status-badge ${router.has_control ? 'status-controlled' : 'status-not-controlled'}`;

            controlMessage.textContent = router.has_control ? 'Full system access established.' : 'Credentials invalid. Access denied.';

            // Button Visibility
            addBtn.style.display = 'none';
            changePwBtn.style.display = router.has_control ? 'block' : 'none';
            editBtn.style.display = 'block';
            deleteBtn.style.display = 'block';

        } else {
            const currentEssid = document.getElementById('current-essid').textContent;
            controlEssid.textContent = currentEssid;
            controlEssid.style.color = 'var(--text-primary)';

            controlIpRow.style.display = 'none';
            controlUserRow.style.display = 'none';
            document.getElementById('control-wifi-pass-row').style.display = 'none';

            controlStatus.textContent = 'NO CONFIG';
            controlStatus.className = 'status-badge status-not-owned';

            controlMessage.textContent = 'System ready. Awaiting router configuration.';

            // Button Visibility
            addBtn.style.display = 'block';
            changePwBtn.style.display = 'none';
            editBtn.style.display = 'none';
            deleteBtn.style.display = 'none';
        }
    }

    // --- EVENT LISTENERS FOR ROUTER CONTROL (Attached ONCE) ---

    document.getElementById('change-wifi-password-btn').addEventListener('click', () => {
        if (currentRouterData && currentRouterData.has_control) {
            changePasswordPopup.style.display = 'block';
        }
    });



    document.getElementById('edit-current-router-btn').addEventListener('click', () => {
        if (currentRouterData) {
            document.getElementById('router-id-input').value = currentRouterData.id;
            document.getElementById('essid-input').value = currentRouterData.essid;
            document.getElementById('router-ip-input').value = currentRouterData.router_ip;
            document.getElementById('username-input').value = currentRouterData.username;
            document.getElementById('password-input').value = currentRouterData.password;
            routerCredentialsPopup.style.display = 'block';
        }
    });

    document.getElementById('delete-current-router-btn').addEventListener('click', () => {
        if (currentRouterData && confirm('CONFIRM DELETION? This action cannot be undone.')) {
            fetch(`/routers/${currentRouterData.id}`, { method: 'DELETE' })
                .then(response => response.json())
                .then(data => {
                    console.log(data.message);
                    fetchAndDisplayRouters();
                });
        }
    });

    document.getElementById('add-current-router-btn').addEventListener('click', () => {
        const currentEssid = document.getElementById('current-essid').textContent;
        document.getElementById('router-id-input').value = '';
        document.getElementById('essid-input').value = currentEssid !== 'N/A' ? currentEssid : '';
        document.getElementById('router-ip-input').value = '';
        document.getElementById('username-input').value = '';
        document.getElementById('password-input').value = '';
        routerCredentialsPopup.style.display = 'block';
    });

    function fetchAndDisplayRouters() {
        fetch('/routers')
            .then(response => response.json())
            .then(routers => {
                if (routers.length > 0) {
                    displayRouterInfo(routers[0]);
                } else {
                    displayRouterInfo(null);
                }
            });
    }

    function fetchAndDisplayKeywords() {
        fetch('/get_keywords')
            .then(response => response.json())
            .then(data => {
                keywordList.innerHTML = '';
                if (data.length === 0) {
                    keywordList.innerHTML = '<p style="text-align: center; color: var(--text-secondary);">NO KEYWORDS DEFINED</p>';
                } else {
                    data.forEach(item => {
                        const div = document.createElement('div');
                        div.className = 'keyword-item';
                        div.innerHTML = `
                            <span>${item.keyword}</span>
                            <div>
                                <button class="edit-keyword-btn" data-id="${item.id}" data-keyword="${item.keyword}">EDIT</button>
                                <button class="delete-keyword-btn" data-id="${item.id}">DELETE</button>
                            </div>
                        `;
                        keywordList.appendChild(div);
                    });
                }
            });
    }

    function updateStatus() {
        function showNotification(message) {
            if (Notification.permission === "granted") {
                new Notification("AIR-WiSec ALERT", {
                    body: message,
                });
            }
        }

        fetch('/status')
            .then(response => response.json())
            .then(data => {
                // Update current network ESSID, BSSID, and Channel
                const currentEssid = document.getElementById('current-essid');
                const currentBssid = document.getElementById('current-bssid');
                const currentChannel = document.getElementById('current-channel');
                const monitoringStatus = document.getElementById('monitoring-status');
                const appVersion = document.getElementById('app-version');

                currentEssid.textContent = data.last_essid || 'N/A';
                currentBssid.textContent = data.last_bssid || 'N/A';
                currentChannel.textContent = data.last_channel || 'N/A';

                let statusText = 'INACTIVE';
                if (data.stopping) statusText = 'TERMINATING...';
                else if (data.monitoring) statusText = 'ACTIVE SCANNING';

                monitoringStatus.textContent = statusText;

                // Visual feedback for monitoring state
                const graphCard = document.getElementById('graph-card');
                if (data.monitoring) {
                    graphCard.classList.add('monitoring-active');
                } else {
                    graphCard.classList.remove('monitoring-active');
                }

                appVersion.textContent = data.version || 'N/A';
                if (!isTogglingSecurity) {
                    securitySwitch.checked = data.security_system_enabled;
                    securityStatusText.textContent = data.security_system_enabled ? 'ENABLED' : 'DISABLED';
                    securityStatusText.style.color = data.security_system_enabled ? 'var(--accent-color)' : 'var(--danger-color)';
                }

                fetchAndDisplayRouters();

                // Update logs
                let attackDetected = false;

                // Smart Log Update Logic
                const isScrolledToBottom = logBox.scrollHeight - logBox.clientHeight <= logBox.scrollTop + 50;
                const hasSelection = window.getSelection().toString().length > 0;

                // Only update if user is NOT selecting text
                if (!hasSelection) {
                    // Clear if empty
                    if (logBox.innerHTML === '') {
                        logBox.innerHTML = ''; // Reset
                    }

                    // We need to sync the log box content with data.logs
                    // Since data.logs is the full history, we should find what's new.
                    // For simplicity in this specific app structure where logs are appended:
                    // We will just rebuild the content if it differs significantly, 
                    // or append if we can match the start.

                    // However, the previous logic was appending 'p' tags.
                    // Let's stick to that structure but be smarter.

                    const currentCount = logBox.childElementCount;
                    const newCount = data.logs.length;

                    if (newCount > currentCount) {
                        // Append only new logs
                        for (let i = currentCount; i < newCount; i++) {
                            const logText = data.logs[i];
                            const p = document.createElement('p');
                            p.textContent = logText;
                            p.style.margin = '2px 0';
                            p.style.borderBottom = '1px solid #111';

                            if (logText.includes('ALERT')) {
                                p.style.color = 'var(--danger-color)';
                                p.style.fontWeight = 'bold';
                                attackDetected = true;
                                if (logText.includes('Deauthentication attack')) {
                                    showNotification(logText);
                                }
                            } else if (logText.includes('Monitoring started') || logText.includes('Monitoring stopped')) {
                                p.style.color = 'var(--accent-color)';
                            }

                            logBox.appendChild(p);
                        }

                        // Auto-scroll ONLY if user was already at bottom
                        if (isScrolledToBottom) {
                            logBox.scrollTop = logBox.scrollHeight;
                        }
                    }
                }

                // --- VISUALIZATION UPDATES ---

                // 1. Update Graph
                // Use actual PPS from backend
                let pps = data.current_pps || 0;

                // Clear graph data when not monitoring
                if (!data.monitoring && !data.stopping) {
                    // Reset all data points to 0 when idle
                    attackGraph.data.datasets[0].data = Array(20).fill(0);
                } else {
                    // Shift data during active monitoring
                    attackGraph.data.labels.shift();
                    attackGraph.data.labels.push('');
                    attackGraph.data.datasets[0].data.shift();
                    attackGraph.data.datasets[0].data.push(pps);
                }

                // Dynamic Y-axis scaling
                const maxDataValue = Math.max(...attackGraph.data.datasets[0].data);
                const minYMax = 50; // Minimum Y-axis for readability
                const padding = 1.2; // 20% padding above max value
                attackGraph.options.scales.y.max = Math.max(minYMax, Math.ceil(maxDataValue * padding));

                // Change color on attack
                if (attackDetected) {
                    attackGraph.data.datasets[0].borderColor = '#ff3333';
                    attackGraph.data.datasets[0].backgroundColor = 'rgba(255, 51, 51, 0.2)';
                    graphCard.classList.add('attack-active');
                    playAlarm(); // Play sound
                } else {
                    attackGraph.data.datasets[0].borderColor = '#00ff9d';
                    attackGraph.data.datasets[0].backgroundColor = 'rgba(0, 255, 157, 0.1)';
                    graphCard.classList.remove('attack-active');
                    stopAlarm(); // Stop sound
                }

                attackGraph.update();

                // 2. Radar Removed

            });
    }

    startButton.addEventListener('click', () => {
        fetch('/start_monitoring')
            .then(response => response.json())
            .then(data => console.log(data.message));
    });

    stopButton.addEventListener('click', () => {
        fetch('/stop_monitoring')
            .then(response => response.json())
            .then(data => console.log(data.message));
    });

    clearLogsBtn.addEventListener('click', () => {
        fetch('/clear_logs')
            .then(response => response.json())
            .then(data => console.log(data.message));
    });

    closeBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            routerCredentialsPopup.style.display = 'none';
            if (changePasswordPopup) changePasswordPopup.style.display = 'none';
            if (keywordManagerPopup) keywordManagerPopup.style.display = 'none';
            if (editKeywordPopup) editKeywordPopup.style.display = 'none';

            // Clear router credentials form
            document.getElementById('router-id-input').value = '';
            document.getElementById('essid-input').value = '';
            document.getElementById('router-ip-input').value = '';
            document.getElementById('username-input').value = '';
            document.getElementById('password-input').value = '';
        });
    });

    saveRouterCredentialsBtn.addEventListener('click', () => {
        const routerId = document.getElementById('router-id-input').value;
        const essid = document.getElementById('essid-input').value.trim();
        const routerIp = document.getElementById('router-ip-input').value.trim();
        const username = document.getElementById('username-input').value.trim();
        const password = document.getElementById('password-input').value.trim();

        if (essid && routerIp && username && password) {
            const url = routerId ? `/routers/${routerId}` : '/routers';
            const method = routerId ? 'PUT' : 'POST';

            fetch(url, {
                method: method,
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    essid: essid,
                    router_ip: routerIp,
                    username: username,
                    password: password
                }),
            })
                .then(response => response.json())
                .then(data => {
                    console.log(data.message);
                    routerCredentialsPopup.style.display = 'none';
                    fetchAndDisplayRouters();
                });
        } else {
            alert('Please fill in all fields.');
        }
    });

    let isTogglingSecurity = false;

    securitySwitch.addEventListener('change', () => {
        isTogglingSecurity = true;
        fetch('/toggle_security', { method: 'POST' })
            .then(response => response.json())
            .then(data => {
                console.log(`Security system ${data.security_system_enabled ? 'enabled' : 'disabled'}`);
                securitySwitch.checked = data.security_system_enabled;
                securityStatusText.textContent = data.security_system_enabled ? 'ENABLED' : 'DISABLED';
                securityStatusText.style.color = data.security_system_enabled ? 'var(--accent-color)' : 'var(--danger-color)';
                isTogglingSecurity = false;
            })
            .catch(err => {
                console.error("Error toggling security:", err);
                isTogglingSecurity = false;
            });
    });

    // Change Password Logic
    confirmChangePasswordBtn.addEventListener('click', () => {
        const newPassword = newWifiPasswordInput.value.trim();

        if (newPassword) {
            confirmChangePasswordBtn.disabled = true;
            confirmChangePasswordBtn.textContent = "EXECUTING...";

            fetch('/change_password', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    new_password: newPassword,
                    update_password: false
                }),
            })
                .then(response => response.json())
                .then(data => {
                    console.log(data.message);
                    alert(data.message);
                    changePasswordPopup.style.display = 'none';
                    newWifiPasswordInput.value = '';
                    confirmChangePasswordBtn.disabled = false;
                    confirmChangePasswordBtn.textContent = "EXECUTE CHANGE";
                })
                .catch(error => {
                    console.error('Error:', error);
                    alert('An error occurred while changing the password.');
                    confirmChangePasswordBtn.disabled = false;
                    confirmChangePasswordBtn.textContent = "EXECUTE CHANGE";
                });
        } else {
            alert("Please enter a new password.");
        }
    });

    generatePasswordBtn.addEventListener('click', () => {
        fetch('/generate_password')
            .then(response => response.json())
            .then(data => {
                newWifiPasswordInput.value = data.new_password;
            });
    });

    // Keyword Manager Logic
    keywordManagerBtn.addEventListener('click', () => {
        keywordManagerPopup.style.display = 'block';
        fetchAndDisplayKeywords();
    });

    addKeywordBtn.addEventListener('click', () => {
        const newKeyword = newKeywordInput.value.trim();
        if (newKeyword) {
            fetch('/add_keyword', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({ keyword: newKeyword }),
            })
                .then(response => response.json())
                .then(data => {
                    console.log(data.message);
                    newKeywordInput.value = '';
                    fetchAndDisplayKeywords();
                });
        }
    });

    clearKeywordsBtn.addEventListener('click', () => {
        if (confirm('CONFIRM DELETION OF ALL KEYWORDS?')) {
            fetch('/delete_all_keywords', { method: 'DELETE' })
                .then(response => response.json())
                .then(data => {
                    console.log(data.message);
                    fetchAndDisplayKeywords();
                });
        }
    });

    keywordList.addEventListener('click', function (event) {
        const target = event.target.closest('button');
        if (!target) return;

        if (target.classList.contains('delete-keyword-btn')) {
            const keywordId = target.dataset.id;
            fetch(`/delete_keyword/${keywordId}`, { method: 'DELETE' })
                .then(response => response.json())
                .then(data => {
                    console.log(data.message);
                    fetchAndDisplayKeywords();
                });
        }

        if (target.classList.contains('edit-keyword-btn')) {
            const keywordId = target.dataset.id;
            const keyword = target.dataset.keyword;
            editKeywordId.value = keywordId;
            editKeywordInput.value = keyword;
            editKeywordPopup.style.display = 'block';
        }
    });

    saveKeywordBtn.addEventListener('click', () => {
        const keywordId = editKeywordId.value;
        const newKeyword = editKeywordInput.value.trim();
        if (newKeyword) {
            fetch(`/update_keyword/${keywordId}`, {
                method: 'PUT',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({ keyword: newKeyword }),
            })
                .then(response => response.json())
                .then(data => {
                    console.log(data.message);
                    editKeywordPopup.style.display = 'none';
                    fetchAndDisplayKeywords();
                });
        }
    });

    window.addEventListener('click', (event) => {
        if (event.target == routerCredentialsPopup) {
            routerCredentialsPopup.style.display = 'none';
        }
        if (event.target == changePasswordPopup) {
            changePasswordPopup.style.display = 'none';
        }
        if (event.target == keywordManagerPopup) {
            keywordManagerPopup.style.display = 'none';
        }
        if (event.target == editKeywordPopup) {
            editKeywordPopup.style.display = 'none';
        }
    });

    setInterval(updateStatus, 1000); // Update status every 1 second for smoother graph
    updateStatus(); // Initial update
});
