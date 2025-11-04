#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# This file is part of Enphase-API <https://github.com/Matthew1471/Enphase-API>
# Copyright (C) 2023 Matthew1471!
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 3 as
# published by the Free Software Foundation.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""
Enphase-API Authentication Module (MicroPython Version)
This module provides classes and methods for interacting with the Enphase® authentication server.
It supports maintaining an authenticated session and generating JWT tokens for use with an IQ
Gateway.

This version is adapted for MicroPython on Raspberry Pico W using urequests.
"""

# Used to generate an OAuth 2.0 Proof Key for Code Exchange (PKCE) code verifier.
try:
    import ubinascii as binascii
except ImportError:
    import binascii

try:
    import uhashlib as hashlib
except ImportError:
    import hashlib

try:
    import urandom as random
except ImportError:
    import random

import gc

# HTTP library for MicroPython
import urequests

# Simple URL parsing for MicroPython
def parse_qs(query_string):
    """Simple query string parser for MicroPython."""
    params = {}
    if not query_string:
        return params
    for pair in query_string.split('&'):
        if '=' in pair:
            key, value = pair.split('=', 1)
            params[key] = [value]
    return params

def urlparse(url):
    """Simple URL parser for MicroPython."""
    # Basic parsing - splits scheme://host/path?query
    class ParseResult:
        def __init__(self):
            self.scheme = ''
            self.netloc = ''
            self.path = ''
            self.query = ''

    result = ParseResult()

    if '://' in url:
        scheme, rest = url.split('://', 1)
        result.scheme = scheme
    else:
        rest = url

    if '?' in rest:
        path_part, result.query = rest.split('?', 1)
    else:
        path_part = rest

    if '/' in path_part:
        result.netloc, result.path = path_part.split('/', 1)
        result.path = '/' + result.path
    else:
        result.netloc = path_part
        result.path = '/'

    return result

def quote(string, safe=''):
    """Simple URL encoding for MicroPython."""
    result = []
    safe_chars = set(safe)
    for char in string:
        if char.isalnum() or char in '-_.~' or char in safe_chars:
            result.append(char)
        else:
            result.append('%{:02X}'.format(ord(char)))
    return ''.join(result)


class Authentication:
    """
    A class to talk to Enphase®'s Cloud based Authentication Server, Entrez (French for "Access").
    This server also supports granting tokens for local access to an IQ Gateway.

    MicroPython version for Raspberry Pico W.
    """

    # Authentication host, Entrez (French for "Access").
    AUTHENTICATION_HOST = 'https://entrez.enphaseenergy.com'

    # Basic headers for requests
    HEADERS = {'Accept': 'application/json'}

    # This sets a 5 minute timeout (MicroPython may not support this in urequests).
    TIMEOUT = 300

    # Holds the session cookie which contains the session token.
    session_cookies = None

    @staticmethod
    def _extract_token_from_response(response):
        """
        Extract the access token from the HTML response of the Entrez authentication server.

        This internal method searches for the access token within the HTML response
        using predefined markers. If the markers change, the method may need to be updated.

        Args:
            response (str): The HTML response from the Entrez authentication server.

        Returns:
            str: The extracted access token.

        Raises:
            ValueError: If the access token cannot be found in the response.
                        This may indicate changes in the response structure.
        """

        # The text that indicates the beginning of a token, if this changes a lot we may have to
        # turn this into a regular expression.
        start_needle = '<textarea name="accessToken" id="JWTToken" cols="30" rows="10" >'

        # Look for the start token text.
        start_position = response.find(start_needle)

        # Check the response contains the expected start of a token result.
        if start_position != -1:
            # Skip past the start_needle.
            start_position += len(start_needle)

            # Look for the end of the token text.
            end_position = response.find('</textarea>', start_position)

            # Check the end_position can be found.
            if end_position != -1:
                # The token can be returned.
                return response[start_position:end_position]

            # The token cannot be returned.
            raise ValueError('Unable to find the end of the token in the Authentication Server response (the response page may have changed).')

        # The token cannot be returned.
        raise ValueError('Unable to find access token in Authentication Server response (the response page may have changed).')

    def authenticate(self, username, password):
        """
        Authenticate with Entrez (with a username and password) and maintains a session.

        Args:
            username (str): The user's Enphase® username for authentication.
            password (str): The user's Enphase® password for authentication.

        Returns:
            bool: True if authentication is successful, False otherwise.
        """

        # Build the login request payload as URL-encoded form data
        data = 'username={}&password={}'.format(quote(username, safe=''), quote(password, safe=''))

        # Send the login request
        response = urequests.post(
            url='{}/login'.format(Authentication.AUTHENTICATION_HOST),
            headers={'Content-Type': 'application/x-www-form-urlencoded', **Authentication.HEADERS},
            data=data
        )

        # Extract SESSION cookie from response headers
        if 'Set-Cookie' in response.headers or 'set-cookie' in response.headers:
            cookie_header = response.headers.get('Set-Cookie') or response.headers.get('set-cookie')
            # Simple cookie parsing for SESSION value
            for cookie_part in cookie_header.split(';'):
                if 'SESSION=' in cookie_part:
                    session_value = cookie_part.split('SESSION=')[1].strip()
                    self.session_cookies = 'SESSION={}'.format(session_value)
                    break

        status = response.status_code
        response.close()
        gc.collect()

        # Return a true/false on whether login was successful.
        return status == 200

    @staticmethod
    def authenticate_oauth(username, password, gateway_serial_number='un-commissioned'):
        """
        Authenticate with Entrez (with a username and password) using OAuth 2.0.
        This is currently using the "Authorization Code Flow with Proof Key for Code Exchange
        (PKCE)" grant.

        Args:
            username (str): The user's Enphase® username for authentication.
            password (str): The user's Enphase® password for authentication.
            gateway_serial_number (str, optional): The serial number of the IQ Gateway.
                Defaults to 'un-commissioned'.

        Returns:
            tuple: A tuple containing the authorisation code and code verifier.
        """

        # OAuth 2.0 Proof Key for Code Exchange (PKCE) in case response is intercepted.
        uri_unreserved_characters = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~'
        code_verifier = ''.join([uri_unreserved_characters[random.randint(0, len(uri_unreserved_characters)-1)] for _ in range(40)])

        # This is sent in the initial request hashed
        # (before the auth server knows the plaintext to prove the request came from us).
        sha256_digest = hashlib.sha256(code_verifier.encode('ascii')).digest()
        code_challenge = binascii.b2a_base64(sha256_digest).decode('ascii').rstrip('=\n').replace('+', '-').replace('/', '_')

        # Build the login and authorisation code request (with PKCE) payload.
        data_parts = [
            'username={}'.format(quote(username, safe='')),
            'password={}'.format(quote(password, safe='')),
            'codeChallenge={}'.format(code_challenge),
            'redirectUri={}'.format(quote('https://envoy.local/auth/callback', safe='')),
            'client=envoy-ui',
            'clientId=envoy-ui-client',
            'authFlow=oauth',
            'serialNum={}'.format(gateway_serial_number)
        ]
        data = '&'.join(data_parts)

        # Send the login request - urequests follows redirects by default
        # We need to check the response for redirect manually
        response = urequests.post(
            url='{}/login'.format(Authentication.AUTHENTICATION_HOST),
            headers={'Content-Type': 'application/x-www-form-urlencoded', **Authentication.HEADERS},
            data=data
        )

        # If successful the authentication server will recommend a redirect to the redirectUri.
        # Note: urequests may auto-follow redirects, check both status codes
        if (response.status_code == 302 or response.status_code == 301) and ('location' in response.headers or 'Location' in response.headers):
            # What is the URL it is redirecting to?
            redirect = response.headers.get('location') or response.headers.get('Location')

            # Split out the component parts of the URL.
            parsed_url = urlparse(redirect)

            # Parse the query string components.
            query_params = parse_qs(parsed_url.query)

            response.close()
            gc.collect()

            # Was there a "code" query string key?
            if 'code' in query_params:
                # Return the code and the code_verifier.
                return query_params.get('code')[0], code_verifier

        response.close()
        gc.collect()

        # If we got to this line then an error occurred.
        raise ValueError('Unable to authenticate using OAuth 2.0.')

    def get_site(self, site_name):
        """
        Get site details (site ID number, full site name and associated IQ Gateway serial numbers)
        from a partial site name.

        Args:
            site_name (str): The partial site name.

        Returns:
            dict: The JSON response containing the site details.
        """

        # Send the site details request.
        response = urequests.get(
            url='{}/site/{}'.format(Authentication.AUTHENTICATION_HOST, quote(site_name, safe='')),
            headers={'Cookie': self.session_cookies, **Authentication.HEADERS} if self.session_cookies else Authentication.HEADERS
        )

        # Get JSON and close response
        result = response.json()
        response.close()
        gc.collect()

        # Return the response.
        return result

    def get_token_for_commissioned_gateway(self, gateway_serial_number):
        """
        Get a JWT token for a specific IQ Gateway which has been commissioned.

        Args:
            gateway_serial_number (str): The serial number of a commissioned IQ Gateway.

        Returns:
            str: The JWT token.
        """

        # Build the request payload.
        data = 'serialNum={}'.format(gateway_serial_number)

        # Send the form request for a token.
        response = urequests.post(
            url='{}/entrez_tokens'.format(Authentication.AUTHENTICATION_HOST),
            headers={
                'Content-Type': 'application/x-www-form-urlencoded',
                'Cookie': self.session_cookies,
                **Authentication.HEADERS
            } if self.session_cookies else {'Content-Type': 'application/x-www-form-urlencoded', **Authentication.HEADERS},
            data=data
        )

        # Get response text
        text = response.text
        response.close()
        gc.collect()

        # Return just the token.
        return self._extract_token_from_response(text)

    def get_token_for_uncommissioned_gateway(self):
        """
        Get a JWT token for all IQ Gateways which have yet to be commissioned.

        Returns:
            str: The JWT token.
        """

        # Build the request payload.
        data = 'uncommissioned=true'

        # Send the form request for a token.
        response = urequests.post(
            url='{}/entrez_tokens'.format(Authentication.AUTHENTICATION_HOST),
            headers={
                'Content-Type': 'application/x-www-form-urlencoded',
                'Cookie': self.session_cookies,
                **Authentication.HEADERS
            } if self.session_cookies else {'Content-Type': 'application/x-www-form-urlencoded', **Authentication.HEADERS},
            data=data
        )

        # Get response text
        text = response.text
        response.close()
        gc.collect()

        # Return just the token.
        return self._extract_token_from_response(text)

    def get_token_from_enlighten_session_id(self, enlighten_session_id, gateway_serial_number, username):
        """
        Get a JWT token for a specific IQ Gateway using an Enlighten session ID.

        Args:
            enlighten_session_id (str): The Enlighten session ID.
            gateway_serial_number (str): The serial number of the IQ Gateway.
            username (str): The Enphase® username associated with the session.

        Returns:
            bytes: The token content.
        """

        # Build the request payload as JSON string
        json_data = '{{"session_id":"{}","serial_num":"{}","username":"{}"}}'.format(
            enlighten_session_id, gateway_serial_number, username
        )

        # This is probably also used internally by the Enlighten website to authorise sessions
        # via Entrez.
        response = urequests.post(
            url='{}/tokens'.format(Authentication.AUTHENTICATION_HOST),
            headers={
                'Content-Type': 'application/json',
                'Cookie': self.session_cookies,
                **Authentication.HEADERS
            } if self.session_cookies else {'Content-Type': 'application/json', **Authentication.HEADERS},
            data=json_data
        )

        # Get content
        content = response.content
        response.close()
        gc.collect()

        # Return just the token.
        return content

    @staticmethod
    def get_token_from_oauth(code, code_verifier):
        """
        Perform an OAuth 2.0 authorisation code exchange for a token (with PKCE).
        This method does not require an open session on the authentication server.

        Args:
            code (str): The authorisation code.
            code_verifier (str): The PKCE code verifier.

        Returns:
            dict: The JSON response containing the token information.
        """

        # Build the exchange authorisation code for a token (with PKCE) request payload.
        data_parts = [
            'code={}'.format(quote(code, safe='')),
            'code_verifier={}'.format(code_verifier),
            'redirect_uri={}'.format(quote('https://envoy.local/auth/callback', safe='')),
            'client_id=envoy-ui-1',
            'grant_type=authorization_code'
        ]
        data = '&'.join(data_parts)

        # This is used internally by the IQ Gateway to exchange an authorisation code for a token.
        response = urequests.post(
            url='{}/oauth/token'.format(Authentication.AUTHENTICATION_HOST),
            headers={'Content-Type': 'application/x-www-form-urlencoded', **Authentication.HEADERS},
            data=data
        )

        # Get JSON and close response
        result = response.json()
        response.close()
        gc.collect()

        # Return the JSON response.
        return result

    @staticmethod
    def check_token_valid(token, gateway_serial_number=None, verify_signature=False):
        """
        This performs JWT token validation to confirm whether a token would likely be valid for a
        local API authentication call.

        NOTE: Full JWT validation is not available in MicroPython due to library limitations.
        This is a simplified version that only checks basic token structure.

        Args:
            token (str):
                The JWT token.
            gateway_serial_number (str, optional):
                The serial number of the IQ Gateway. Defaults to None.
            verify_signature (bool, optional):
                Whether to verify the token signature. Not supported in MicroPython.

        Returns:
            bool: True if the token appears structurally valid, False otherwise.
        """

        # Basic JWT structure check (3 parts separated by dots)
        try:
            parts = token.split('.')
            if len(parts) != 3:
                return False

            # Try to decode the payload (middle part)
            # Add padding if needed
            payload_part = parts[1]
            padding = 4 - (len(payload_part) % 4)
            if padding != 4:
                payload_part += '=' * padding

            # Decode base64
            payload_bytes = binascii.a2b_base64(payload_part.replace('-', '+').replace('_', '/'))

            # Check if it's valid (basic check - token exists and has structure)
            # Note: Full JWT validation with expiry, audience, etc. requires additional libraries
            # not available in MicroPython
            return len(payload_bytes) > 0

        except Exception:
            return False

    def logout(self):
        """
        Close the current session to the authentication server.

        Returns:
            bool: True if logout is successful, False otherwise.
        """

        # Send the logout request.
        response = urequests.post(
            url='{}/logout'.format(Authentication.AUTHENTICATION_HOST),
            headers={
                'Cookie': self.session_cookies,
                **Authentication.HEADERS
            } if self.session_cookies else Authentication.HEADERS
        )

        status = response.status_code
        response.close()
        gc.collect()

        # Just return whether this call was successful or not.
        return status == 200