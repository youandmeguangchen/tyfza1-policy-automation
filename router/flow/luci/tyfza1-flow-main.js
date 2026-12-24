'use strict';
'require view';
'require rpc';
'require poll';
'require ui';

var callStatus = rpc.declare({ object: 'luci.tyfza1-flow', method: 'status', expect: {} });
var callSave = rpc.declare({ object: 'luci.tyfza1-flow', method: 'save_config', params: ['settings', 'rules_json'], expect: {}, reject: true });
var callApply = rpc.declare({ object: 'luci.tyfza1-flow', method: 'apply', expect: {}, reject: true });
var callProbe = rpc.declare({ object: 'luci.tyfza1-flow', method: 'probe', expect: {}, reject: true });
var callDnsQuery = rpc.declare({ object: 'luci.tyfza1-flow', method: 'dns_query', params: ['domain', 'target'], expect: {}, reject: true });
var callLogs = rpc.declare({ object: 'luci.tyfza1-flow', method: 'logs', expect: {} });

function note(msg, type) {
	ui.addNotification(null, E('p', {}, msg), type || 'info');
}

function trim(v) {
	return (v == null) ? '' : String(v).replace(/^\s+|\s+$/g, '');
}

function fmtTime(v) {
	if (!v) return '—';
	return String(v).replace('T', ' ');
}

function rpcErr(err) {
	return (err && err.message) ? err.message : String(err);
}

function statusMeta(rt) {
	var s = rt.status || 'starting';
	var recovering = (s === 'fallback' && rt.reason === 'recovering');
	if (s === 'healthy') return { text: '正常', color: '#2e7d32' };
	if (s === 'degraded') return { text: '探测异常（未回退）', color: '#ef6c00' };
	if (s === 'fallback') return { text: recovering ? 'DNS 已回退（恢复确认中）' : 'DNS 已回退', color: '#c62828' };
	if (s === 'disabled') return { text: 'DNS 监控已关闭', color: '#616161' };
	if (s === 'starting') return { text: '启动中', color: '#1565c0' };
	return { text: s, color: '#616161' };
}

function reasonText(rt) {
	var r = rt.reason || '';
	if (r === '') return '—';
	if (r === 'n3450-unreachable') return 'N3450 不可达 (ping)';
	if (r === 'n3450-dns-timeout') return 'N3450 DNS 查询超时';
	if (r === 'n3450-dns-no-answer') return 'N3450 DNS 无 A 记录应答';
	if (r === 'recovering') return 'N3450 已恢复，等待连续成功确认';
	if (r === 'inherited-fallback-config') return '启动时继承 DNS 回退配置';
	if (r === 'no-probe-enabled') return '未启用任何探测';
	return r;
}

function dnsModeText(v) {
	if (v === 'normal') return 'N3450 DNS；(dnsmasq noresolv=1)';
	if (v === 'fallback') return 'ISP / resolvfile 回退；(dnsmasq noresolv=0)';
	if (v === 'other') return '非预期配置（请检查）';
	return v || '未知';
}

function pill(text, color) {
	return E('span', { style: 'display:inline-block;padding:2px 9px;border-radius:10px;color:#fff;font-weight:600;background:' + color }, text);
}

function tableRows(rows) {
	var trs = [];
	for (var i = 0; i < rows.length; i++) {
		trs.push(E('tr', {}, [
			E('th', { style: 'width:180px;text-align:left;vertical-align:top;font-weight:600' }, rows[i][0]),
			E('td', {}, rows[i][1])
		]));
	}
	return E('table', { class: 'table', style: 'width:100%' }, E('tbody', {}, trs));
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load: function() {
		return Promise.all([callStatus(), callLogs()]);
	},

	render: function(data) {
		var st = data[0] || {};
		var lg = data[1] || { output: '' };
		var g = st.global || {};
		var rules = st.rules || [];
		var runtime = st.runtime || {};

		var statusPill = E('span', {});
		var statusBody = E('div', {});
		var logPre = E('pre', { style: 'max-height:280px;overflow:auto;white-space:pre-wrap;margin:0;font-size:12px' }, (lg.output || '（暂无日志）'));

		function updateStatus(obj) {
			var rt = (obj && obj.runtime) ? obj.runtime : {};
			var meta = statusMeta(rt);
			while (statusPill.firstChild) statusPill.removeChild(statusPill.firstChild);
			statusPill.appendChild(pill(meta.text, meta.color));
			while (statusBody.firstChild) statusBody.removeChild(statusBody.firstChild);
			statusBody.appendChild(tableRows([
				['当前状态', statusPill],
				['DNS 实际配置', dnsModeText(rt.dns_actual)],
				['DNS 回退标志', rt.fallback_active === '1' ? '已启用（自动恢复）' : '未启用'],
				['探测结果', rt.probe_ok === '1' ? '成功' : rt.probe_ok === '0' ? '失败' : '—'],
				['原因', reasonText(rt)],
				['连续失败 / 连续成功', (rt.fail_count || '0') + ' / ' + (rt.success_count || '0')],
				['最近探测', fmtTime(rt.last_probe)],
				['最近状态切换', fmtTime(rt.last_change)],
				['规则链 / 计数', (rt.nft_chain === '1' ? '运行中' : '未加载') + '；包 ' + (rt.nft_packets || '0') + '，字节 ' + (rt.nft_bytes || '0')],
				['分流规则 / 路由表', 'active_rules=' + (rt.rule_count || '0') + '；ip rule=' + (rt.ip_rule_proxy === '1' ? 'OK' : '缺失') + '；table ' + (g.table || '888') + ' route=' + (rt.route_table === '1' ? 'OK' : '缺失')],
				['配置已加载', rt.config_applied === '1' ? '是' : '否'],
				['最近错误', rt.last_error ? rt.last_error : '—']
			]));
		}

		function refreshAll() {
			return Promise.all([callStatus(), callLogs()]).then(function(res) {
				updateStatus(res[0]);
				if (res[1] && res[1].output != null) logPre.textContent = res[1].output || '（暂无日志）';
			});
		}

		function refreshLogs() {
			return callLogs().then(function(res) {
				if (res && res.output != null) logPre.textContent = res.output || '（暂无日志）';
			});
		}

		// ----- status card -----
		var btnProbe = E('button', {
			type: 'button', class: 'btn cbi-button cbi-button-action',
			click: function() {
				btnProbe.disabled = true;
				note('正在通过 N3450 执行健康探测...', 'info');
				callProbe().then(function(res) {
					updateStatus(res);
					note('探测完成，状态已刷新。', 'info');
					return refreshLogs();
				}).catch(function(err) {
					note('探测失败：' + rpcErr(err), 'error');
				}).then(function() { btnProbe.disabled = false; });
			}
		}, '立即探测');

		var btnRefresh = E('button', {
			type: 'button', class: 'btn cbi-button cbi-button-action',
			click: function() { refreshAll().catch(function(err) { note('刷新失败：' + rpcErr(err), 'error'); }); }
		}, '刷新状态与日志');

		var statusCard = E('div', { class: 'cbi-section' }, [
			E('h3', {}, 'TYFZA1 Flow 状态'),
			statusBody,
			E('div', { style: 'margin-top:10px;display:flex;gap:8px;flex-wrap:wrap' }, [btnProbe, btnRefresh]),
			E('p', { class: 'cbi-section-descr', style: 'margin-top:8px' }, 'N3450 连续失活达到阈值后，仅将 dnsmasq 上游回退到 ISP/resolvfile；分流规则标记、ip rule 和 table ' + (g.table || '888') + ' 保留（境外流量可能不可达，国内/直连不受影响）。恢复确认后自动切回 N3450 DNS。')
		]);

		// ----- routing form -----
		var chkEnabled = E('input', { type: 'checkbox' });
		chkEnabled.checked = (g.enabled === '1');
		var selMode = E('select', { class: 'cbi-input-select' }, [
			E('option', { value: 'pilot' }, 'Pilot：仅下方启用的客户端规则'),
			E('option', { value: 'all_lan' }, 'All LAN：所有符合条件的局域网客户端')
		]);
		selMode.value = (g.mode === 'all_lan') ? 'all_lan' : 'pilot';
		var chkDnsWatch = E('input', { type: 'checkbox' });
		chkDnsWatch.checked = (g.dns_watch_enabled === '1');
		function numInput(val) {
			return E('input', { type: 'text', class: 'cbi-input-text', value: val || '', style: 'width:90px' });
		}
		var inpInterval = numInput(g.health_interval);
		var inpTimeout = numInput(g.health_timeout);
		var inpFails = numInput(g.health_failures);
		var inpSuccesses = numInput(g.health_successes);
		var inpProbeDomain = E('input', { type: 'text', class: 'cbi-input-text', value: g.dns_probe_domain || 'example.com', style: 'width:240px' });
		var inpHealthCfg = E('div', { class: 'cbi-value cbi-value-last' }, [
			E('label', { class: 'cbi-value-title' }, '探测周期 / 超时 / 失败阈值 / 恢复阈值'),
			E('div', { class: 'cbi-value-field' }, [
				inpInterval, E('span', {}, ' 秒；超时 '), inpTimeout, E('span', {}, ' 秒；失败 '),
				inpFails, E('span', {}, ' 次；恢复 '), inpSuccesses, E('span', {}, ' 次')
			])
		]);

		var rulesBody = E('tbody', {});
		var ruleRows = [];

		function makeRuleRow(rule) {
			var en = E('input', { type: 'checkbox' });
			en.checked = (rule.enabled === '1' || rule.enabled === 1 || rule.enabled === true);
			var label = E('input', { type: 'text', class: 'cbi-input-text', value: rule.label || '', style: 'width:100%' });
			var src = E('input', { type: 'text', class: 'cbi-input-text', value: rule.src || '', placeholder: '192.168.1.x 或 CIDR', style: 'width:100%' });
			var dst = E('input', { type: 'text', class: 'cbi-input-text', value: rule.dst || '', placeholder: '留空=任意（非CN/直连）', style: 'width:100%' });
			var row = { enabledEl: en, labelEl: label, srcEl: src, dstEl: dst, tr: null };
			row.tr = E('tr', {}, [
				E('td', {}, en),
				E('td', {}, label),
				E('td', {}, src),
				E('td', {}, dst),
				E('td', { style: 'white-space:nowrap' }, E('button', {
					type: 'button', class: 'btn cbi-button cbi-button-remove',
					click: function() {
						var idx = ruleRows.indexOf(row);
						if (idx >= 0) ruleRows.splice(idx, 1);
						if (row.tr.parentNode) row.tr.parentNode.removeChild(row.tr);
					}
				}, '删除'))
			]);
			return row;
		}

		for (var i = 0; i < rules.length; i++) {
			var rr = makeRuleRow(rules[i]);
			ruleRows.push(rr);
			rulesBody.appendChild(rr.tr);
		}

		var btnAddRule = E('button', {
			type: 'button', class: 'btn cbi-button cbi-button-add',
			click: function() {
				var rr2 = makeRuleRow({ enabled: '1', label: '新客户端', src: '', dst: '' });
				ruleRows.push(rr2);
				rulesBody.appendChild(rr2.tr);
			}
		}, '添加客户端规则');

		var btnSave = E('button', {
			type: 'button', class: 'btn cbi-button cbi-button-apply',
			click: function() {
				var cleanRules = [];
				for (var j = 0; j < ruleRows.length; j++) {
					var r = ruleRows[j];
					var src = trim(r.srcEl.value);
					var dst = trim(r.dstEl.value);
					if (!src) {
						note('第 ' + (j + 1) + ' 条规则缺少源 IP/CIDR。', 'error');
						r.srcEl.focus();
						return;
					}
					cleanRules.push({
						enabled: r.enabledEl.checked ? '1' : '0',
						label: trim(r.labelEl.value),
						src: src,
						dst: dst
					});
				}
				var settings = {
					enabled: chkEnabled.checked ? '1' : '0',
					mode: selMode.value,
					dns_watch_enabled: chkDnsWatch.checked ? '1' : '0',
					health_interval: trim(inpInterval.value),
					health_timeout: trim(inpTimeout.value),
					health_failures: trim(inpFails.value),
					health_successes: trim(inpSuccesses.value),
					dns_probe_domain: trim(inpProbeDomain.value)
				};
				btnSave.disabled = true;
				note('正在保存配置并重载 fw4 规则（失败会自动回滚）...', 'info');
				callSave(settings, JSON.stringify(cleanRules)).then(function(res) {
					if (res && res.ok) note('保存并应用成功。', 'info');
					else note('保存失败：' + ((res && (res.error || res.message)) || '未知错误'), 'error');
					return refreshAll();
				}).catch(function(err) {
					note('保存失败：' + rpcErr(err), 'error');
				}).then(function() { btnSave.disabled = false; });
			}
		}, '保存并应用');

		var routingCard = E('div', { class: 'cbi-section' }, [
			E('h3', {}, 'IP 分流规则'),
			E('div', { class: 'cbi-value' }, [
				E('label', { class: 'cbi-value-title' }, '启用分流标记'),
				E('div', { class: 'cbi-value-field' }, [chkEnabled, E('span', { class: 'cbi-value-description' }, ' 关闭后不生成任何标记规则（表 ' + (g.table || '888') + ' 规则保留无害）')])
			]),
			E('div', { class: 'cbi-value' }, [
				E('label', { class: 'cbi-value-title' }, '作用范围'),
				E('div', { class: 'cbi-value-field' }, [selMode])
			]),
			E('div', { class: 'cbi-value' }, [
				E('label', { class: 'cbi-value-title' }, 'N3450 失活 DNS 回退'),
				E('div', { class: 'cbi-value-field' }, [chkDnsWatch, E('span', { class: 'cbi-value-description' }, ' 启用：ping N3450 + 通过 N3450 查询探测域名；连续失败后切换 dnsmasq 到 ISP DNS')])
			]),
			inpHealthCfg,
			E('div', { class: 'cbi-value' }, [
				E('label', { class: 'cbi-value-title' }, 'DNS 探测域名'),
				E('div', { class: 'cbi-value-field' }, [inpProbeDomain])
			]),
			E('p', { class: 'cbi-section-descr' }, '自动豁免（不会被打标）：配置的 LAN 入接口；直连标记 0x100；skip_src/skip_dst（N3450/VPS/私网等，路由本地配置）；目的为 CN 集合 @cn_ipv4。协议限 TCP/UDP。'),
			E('table', { class: 'table', style: 'width:100%' }, [
				E('thead', {}, E('tr', {}, [
					E('th', { style: 'width:48px' }, '启用'),
					E('th', {}, '标签'),
					E('th', {}, '源 IPv4 / CIDR'),
					E('th', {}, '目的 IPv4 / CIDR（可选）'),
					E('th', {}, '操作')
				])),
				rulesBody
			]),
			E('div', { style: 'margin-top:10px;display:flex;gap:8px;flex-wrap:wrap' }, [btnAddRule, btnSave])
		]);

		// ----- DNS query card -----
		var inpQuery = E('input', { type: 'text', class: 'cbi-input-text', value: 'example.com', style: 'width:260px' });
		var selTarget = E('select', { class: 'cbi-input-select' }, [
			E('option', { value: 'both' }, '路由器 DNS 与 N3450 DNS 对比'),
			E('option', { value: 'router' }, '仅路由器 dnsmasq (127.0.0.1)'),
			E('option', { value: 'n3450' }, '仅 N3450 SmartDNS (下游 DNS)')
		]);
		selTarget.value = 'both';
		var queryOut = E('div', { style: 'margin-top:10px' });

		function renderOneTarget(title, r) {
			if (!r) return null;
			var answers = (r.answers && r.answers.length) ? r.answers.join(', ') : (r.ok ? '无 A 记录' : '查询失败/超时');
			return E('div', { style: 'margin-bottom:10px' }, [
				E('div', {}, [E('strong', {}, title + ' (' + (r.server || '') + ')'), E('div', { style: 'margin-top:2px' }, answers)]),
				E('details', { style: 'margin-top:4px' }, [
					E('summary', {}, '原始输出'),
					E('pre', { style: 'white-space:pre-wrap;margin:4px 0;font-size:12px' }, r.raw || '')
				])
			]);
		}

		var btnQuery = E('button', {
			type: 'button', class: 'btn cbi-button cbi-button-action',
			click: function() {
				var domain = trim(inpQuery.value);
				if (!domain) { note('请输入要查询的域名。', 'error'); return; }
				btnQuery.disabled = true;
				while (queryOut.firstChild) queryOut.removeChild(queryOut.firstChild);
				queryOut.appendChild(E('p', {}, '正在查询...'));
				callDnsQuery(domain, selTarget.value).then(function(res) {
					while (queryOut.firstChild) queryOut.removeChild(queryOut.firstChild);
					if (!res || !res.ok) {
						queryOut.appendChild(E('p', { style: 'color:#c62828' }, '查询失败：' + ((res && res.error) || '未知错误')));
						return;
					}
					var rs = res.results || {};
					if (rs.router) queryOut.appendChild(renderOneTarget('路由器 dnsmasq', rs.router));
					if (rs.n3450) queryOut.appendChild(renderOneTarget('N3450 SmartDNS', rs.n3450));
				}).catch(function(err) {
					while (queryOut.firstChild) queryOut.removeChild(queryOut.firstChild);
					queryOut.appendChild(E('p', { style: 'color:#c62828' }, '查询失败：' + rpcErr(err)));
				}).then(function() { btnQuery.disabled = false; });
			}
		}, '查询 DNS');

		var dnsQueryCard = E('div', { class: 'cbi-section' }, [
			E('h3', {}, 'DNS 查询'),
			E('div', { class: 'cbi-value cbi-value-last' }, [
				E('label', { class: 'cbi-value-title' }, '域名 / 目标'),
				E('div', { class: 'cbi-value-field', style: 'display:flex;gap:8px;flex-wrap:wrap' }, [inpQuery, selTarget, btnQuery])
			]),
			queryOut
		]);

		// ----- logs card -----
		var btnRefreshLogs = E('button', {
			type: 'button', class: 'btn cbi-button cbi-button-action',
			click: function() { refreshLogs().then(function() { note('日志已刷新。', 'info'); }).catch(function(err) { note('日志刷新失败：' + rpcErr(err), 'error'); }); }
		}, '刷新日志');
		var logsCard = E('div', { class: 'cbi-section' }, [
			E('h3', {}, '运行日志（/var/log/tyfza1-flow.log）'),
			logPre,
			E('div', { style: 'margin-top:10px' }, btnRefreshLogs)
		]);

		updateStatus(st);
		poll.add(function() {
			return callStatus().then(function(res) {
				updateStatus(res);
				return true;
			}).catch(function() { return true; });
		}, 5);

		return E('div', {}, [statusCard, routingCard, dnsQueryCard, logsCard]);
	}
});
