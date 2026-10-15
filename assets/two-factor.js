/* Local authenticator QR rendering. Secrets stay on the profile page. */
(function () {
	'use strict';
	document.querySelectorAll('[data-witen-otpauth]').forEach(function (element) {
		try {
			var qr = qrcodegen.QrCode.encodeText(element.dataset.witenOtpauth, qrcodegen.QrCode.Ecc.MEDIUM);
			var border = 4;
			var path = [];
			for (var y = 0; y < qr.size; y++) {
				for (var x = 0; x < qr.size; x++) {
					if (qr.getModule(x, y)) {
						path.push('M' + (x + border) + ',' + (y + border) + 'h1v1h-1z');
					}
				}
			}
			var svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
			svg.setAttribute('viewBox', '0 0 ' + (qr.size + border * 2) + ' ' + (qr.size + border * 2));
			svg.setAttribute('width', '200');
			svg.setAttribute('height', '200');
			svg.setAttribute('role', 'img');
			svg.setAttribute('aria-label', 'Authenticator setup QR code');
			svg.setAttribute('shape-rendering', 'crispEdges');
			var background = document.createElementNS(svg.namespaceURI, 'rect');
			background.setAttribute('width', '100%');
			background.setAttribute('height', '100%');
			background.setAttribute('fill', '#fff');
			var modules = document.createElementNS(svg.namespaceURI, 'path');
			modules.setAttribute('d', path.join(' '));
			modules.setAttribute('fill', '#000');
			svg.append(background, modules);
			element.replaceChildren(svg);
		} catch (_) {
			// The server-rendered secret supports setup when QR rendering is unavailable.
		}
	});
}());
