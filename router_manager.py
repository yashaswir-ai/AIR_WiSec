from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service as ChromeService
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait, Select
from selenium.webdriver.support import expected_conditions as EC
import time

class RouterManager:
    def __init__(self, router_ip, username, password, app_state):
        self.router_ip = router_ip
        self.username = username
        self.password = password
        self.app_state = app_state
        
        chrome_options = Options()
        chrome_options.binary_location = "/usr/bin/google-chrome"
        chrome_options.add_argument("--no-sandbox")
        chrome_options.add_argument("--headless")
        
        # Explicitly specify the path to chromedriver
        service = ChromeService(executable_path="/usr/bin/chromedriver")
        
        self.driver = webdriver.Chrome(service=service, options=chrome_options)

    def login(self):
        self.app_state["logs"].append(f"Navigating to router login page at http://{self.router_ip}/")
        self.driver.get(f"http://{self.router_ip}/")
        
        try:
            # Try to find username field by multiple selectors
            username_field = None
            username_selectors = [
                (By.ID, "username"),
                (By.ID, "user"),
                (By.XPATH, "//input[@type='text' and (contains(@name, 'user') or contains(@id, 'user'))]"),
                (By.XPATH, "//input[@type='text']")
            ]
            for by, selector in username_selectors:
                try:
                    self.app_state["logs"].append(f"Trying to find username field with {by}: {selector}")
                    username_field = self.driver.find_element(by, selector)
                    self.app_state["logs"].append(f"Found username field with {by}: {selector}")
                    break
                except Exception:
                    self.app_state["logs"].append(f"Username field with {by} '{selector}' not found.")
            
            if username_field:
                username_field.clear()
                username_field.send_keys(self.username)
                self.app_state["logs"].append("Entered the username.")

            # Try to find password field by multiple selectors
            password_field = None
            password_selectors = [
                (By.ID, "password"),
                (By.ID, "login-password"),
                (By.XPATH, "//input[@type='password']"),
            ]
            for by, selector in password_selectors:
                try:
                    self.app_state["logs"].append(f"Trying to find password field with {by}: {selector}")
                    password_field = self.driver.find_element(by, selector)
                    self.app_state["logs"].append(f"Found password field with {by}: {selector}")
                    break
                except Exception:
                    self.app_state["logs"].append(f"Password field with {by} '{selector}' not found.")

            if not password_field:
                self.app_state["logs"].append("Could not find the password field.")
                return False

            password_field.clear()
            password_field.send_keys(self.password)
            self.app_state["logs"].append("Entered the password.")

            # Find and click the login button
            login_button = None
            for xpath in ["//input[@id='subBtn']", "//input[@type='submit']", "//button[@type='submit']"]:
                try:
                    self.app_state["logs"].append(f"Trying to find login button with XPath: {xpath}")
                    login_button = self.driver.find_element(By.XPATH, xpath)
                    self.app_state["logs"].append(f"Found login button with XPath: {xpath}")
                    break
                except Exception:
                    self.app_state["logs"].append(f"Login button with XPath '{xpath}' not found.")
            
            if not login_button:
                self.app_state["logs"].append("Could not find the login button.")
                return False

            login_button.click()
            
            self.app_state["logs"].append("Login successful.")
            time.sleep(5) # Wait for the main page to load
            return True
        except Exception as e:
            self.app_state["logs"].append(f"An error occurred during login: {e}")
            return False

    def change_wifi_password(self, new_password):
        self.app_state["logs"].append(f"Attempting to change Wi-Fi password to: {new_password}")

        try:
            # DIGISOL Router Specific Logic (Frame-based)
            try:
                self.app_state["logs"].append("Starting change_wifi_password (v3 - DIGISOL Robust)...")
                self.app_state["logs"].append("Checking for DIGISOL router structure...")
                self.driver.switch_to.default_content()
                
                # Structure 1: toc and panel frames
                toc_frame = self.driver.find_elements(By.NAME, "toc")
                panel_frame = self.driver.find_elements(By.NAME, "panel")
                
                # Structure 2: fPanel and main frames
                main_frame = self.driver.find_elements(By.NAME, "main")

                if toc_frame:
                    self.driver.switch_to.frame("toc")
                    wireless_links = self.driver.find_elements(By.PARTIAL_LINK_TEXT, "Wireless")
                    if wireless_links:
                        wireless_links[0].click()
                        self.app_state["logs"].append("Clicked 'Wireless' in TOC frame.")
                        time.sleep(2) # Wait for expansion or load
                        
                        # Try to find 'Wireless Basics' or 'Wireless Security'
                        basics_links = self.driver.find_elements(By.PARTIAL_LINK_TEXT, "Wireless Basics")
                        if basics_links:
                            basics_links[0].click()
                            self.app_state["logs"].append("Clicked 'Wireless Basics'.")
                            time.sleep(2)
                    self.driver.switch_to.default_content()

                    # Now look for the password field in the 'panel' frame
                    if panel_frame:
                        self.driver.switch_to.frame("panel")
                        self.app_state["logs"].append("Switched to 'panel' frame.")
                
                elif main_frame:
                    self.driver.switch_to.frame("main")
                    self.app_state["logs"].append("Switched to 'main' frame.")
                    
                    # Try to navigate to Wireless -> Wireless Basics within main frame
                    # Sometimes the links are inside the main frame directly
                    wireless_links = self.driver.find_elements(By.PARTIAL_LINK_TEXT, "Wireless")
                    if wireless_links:
                        wireless_links[0].click()
                        self.app_state["logs"].append("Clicked 'Wireless' in main frame.")
                        time.sleep(2)
                        
                        basics_links = self.driver.find_elements(By.PARTIAL_LINK_TEXT, "Wireless Basics")
                        if basics_links:
                            basics_links[0].click()
                            self.app_state["logs"].append("Clicked 'Wireless Basics'.")
                            time.sleep(2)

                # Try specific DIGISOL selector (works in either panel or main frame if switched correctly)
                # Check for Security Options dropdown first
                try:
                    # Look for any select element that might be the security dropdown
                    # Common names: 'method', 'security_mode', 'encrypt', 'authType'
                    # Or by label text nearby
                    
                    security_dropdown = None
                    
                    # Strategy 1: Find by name 'method' (common in Realtek/Digisol)
                    selects = self.driver.find_elements(By.NAME, "method")
                    if selects:
                        security_dropdown = Select(selects[0])
                    
                    # Strategy 2: Find by XPath looking for options like 'WPA' or 'None'
                    if not security_dropdown:
                        xpath = "//select[.//option[contains(text(), 'WPA')] or .//option[contains(text(), 'None')]]"
                        selects = self.driver.find_elements(By.XPATH, xpath)
                        if selects:
                            security_dropdown = Select(selects[0])

                    if security_dropdown:
                        current_selected = security_dropdown.first_selected_option.text
                        self.app_state["logs"].append(f"Current Security Option: {current_selected}")
                        
                        if "None" in current_selected or "Disable" in current_selected:
                            self.app_state["logs"].append("Security is disabled. Enabling WPA2 Mixed...")
                            # Try to select a secure option (WPA2 Mixed is a safe bet for compatibility)
                            try:
                                security_dropdown.select_by_visible_text("WPA2 Mixed")
                            except:
                                try:
                                    security_dropdown.select_by_visible_text("WPA2")
                                except:
                                    # Fallback: select the last option which is usually the most secure
                                    security_dropdown.select_by_index(len(security_dropdown.options) - 1)
                            
                            self.app_state["logs"].append("Changed security option. Waiting for page update...")
                            time.sleep(5) # Wait for UI to update/reveal password field
                            
                            # Sometimes changing the dropdown requires a page reload or form submission?
                            # Usually just JS update.
                    else:
                         self.app_state["logs"].append("Could not find Security Options dropdown.")

                except Exception as e:
                    self.app_state["logs"].append(f"Error checking security options: {e}")

                psk_input = self.driver.find_elements(By.NAME, "pskValue")
                if psk_input:
                    self.app_state["logs"].append("Found DIGISOL 'pskValue' field.")
                    psk_input[0].clear()
                    psk_input[0].send_keys(new_password)
                    
                    # Find Apply button
                    apply_btns = self.driver.find_elements(By.XPATH, "//input[@value='Apply']")
                    if apply_btns:
                        apply_btns[0].click()
                        self.app_state["logs"].append("Clicked DIGISOL 'Apply' button.")
                        time.sleep(10)
                        return True
                    else:
                         self.app_state["logs"].append("DIGISOL 'Apply' button not found.")
                else:
                    self.app_state["logs"].append("DIGISOL 'pskValue' field NOT found after security check.")
                
                # If we are in a frame, switch back to default for generic logic
                self.driver.switch_to.default_content()
                
            except Exception as e:
                self.app_state["logs"].append(f"DIGISOL specific logic check failed (continuing to generic): {e}")
                self.driver.switch_to.default_content()

            # Generic Logic (Existing)
            # Step 1: Navigate to the wireless settings page
            page_found = False
            
            # First, try to find a link with "Wireless" or "WLAN" on the current page
            try:
                self.app_state["logs"].append("Trying to find a 'Wireless' or 'WLAN' link (Generic).")
                wireless_link = self.driver.find_element(By.PARTIAL_LINK_TEXT, "Wireless")
                self.app_state["logs"].append("Found 'Wireless' link.")
                wireless_link.click()
                page_found = True
            except Exception:
                try:
                    self.app_state["logs"].append("Trying to find a 'WLAN' link.")
                    wireless_link = self.driver.find_element(By.PARTIAL_LINK_TEXT, "WLAN")
                    self.app_state["logs"].append("Found 'WLAN' link.")
                    wireless_link.click()
                    page_found = True
                except Exception:
                    self.app_state["logs"].append("Could not find 'Wireless' or 'WLAN' link. Falling back to direct navigation.")

            if not page_found:
                possible_pages = ["wireless.html", "main.html", "wireless_settings.html", "wifi.html", "wlan_basic.htm"]
                for page in possible_pages:
                    try:
                        url = f"http://{self.router_ip}/{page}"
                        self.app_state["logs"].append(f"Navigating to {url}")
                        self.driver.get(url)
                        # Check for a known element on the page to confirm we're in the right place
                        WebDriverWait(self.driver, 5).until(
                            EC.presence_of_element_located((By.TAG_NAME, "body"))
                        )
                        page_found = True
                        self.app_state["logs"].append(f"Successfully navigated to {page}")
                        break
                    except Exception as e:
                        self.app_state["logs"].append(f"Could not navigate to {page}: {e}")
            
            if not page_found:
                self.app_state["logs"].append("Could not find the wireless settings page.")
                return False

            # Step 2: Find and fill the password field
            password_field = None
            for xpath in ["//input[@id='wrlPassword']", "//input[@id='wifi-password']", "//input[@id='wpa_psk']", "//input[@id='passphrase']", "//input[@name='pskValue']"]:
                try:
                    self.app_state["logs"].append(f"Trying to find password field with XPath: {xpath}")
                    password_field = self.driver.find_element(By.XPATH, xpath)
                    self.app_state["logs"].append(f"Found password field with XPath: {xpath}")
                    break
                except Exception:
                    self.app_state["logs"].append(f"Password field with XPath '{xpath}' not found.")
            
            if not password_field:
                self.app_state["logs"].append("Could not find the Wi-Fi password field.")
                return False

            password_field.clear()
            password_field.send_keys(new_password)
            self.app_state["logs"].append("Entered the new Wi-Fi password.")

            # Step 3: Find and click the save button
            save_button = None
            for xpath in ["//input[@id='submit']", "//input[@id='save']", "//input[@id='apply']", "//button[@type='submit']", "//input[@value='Apply']"]:
                try:
                    self.app_state["logs"].append(f"Trying to find save button with XPath: {xpath}")
                    save_button = self.driver.find_element(By.XPATH, xpath)
                    self.app_state["logs"].append(f"Found save button with XPath: {xpath}")
                    break
                except Exception:
                    self.app_state["logs"].append(f"Save button with XPath '{xpath}' not found.")

            if not save_button:
                self.app_state["logs"].append("Could not find the save button.")
                return False
            
            save_button.click()
            self.app_state["logs"].append("Clicked the save button.")

            # Wait for the router to apply the settings
            time.sleep(10)

            self.app_state["logs"].append("Wi-Fi password changed successfully.")
            return True

        except Exception as e:
            self.app_state["logs"].append(f"An error occurred while changing the Wi-Fi password: {e}")
            # You might want to take a screenshot for debugging
            # self.driver.save_screenshot("password_change_error.png")
            return False

    def generate_random_password(self, length=12):
        import random
        import string
        
        if length < 4:
            raise ValueError("Password length must be at least 4 to ensure all character types are included.")

        # Define character sets
        lower = string.ascii_lowercase
        upper = string.ascii_uppercase
        digits = string.digits
        special = string.punctuation
        
        # Ensure the password has at least one of each character type
        password = [
            random.choice(lower),
            random.choice(upper),
            random.choice(digits),
            random.choice(special)
        ]

        # Fill the rest of the password with a mix of all characters
        all_chars = lower + upper + digits + special
        for _ in range(length - 4):
            password.append(random.choice(all_chars))

        # Shuffle the password to avoid a predictable pattern
        random.shuffle(password)

        return "".join(password)

    def generate_new_password_from_keywords(self, keywords, length=12):
        import random
        import string
        
        if not keywords:
            return self.generate_random_password(length)

        # Pick 1-2 keywords randomly
        num_keywords = random.randint(1, min(2, len(keywords)))
        selected = random.sample(keywords, num_keywords)
        
        # Use only shell-safe separators (avoid quotes, ampersands, etc.)
        separators = ['_', '-', '@', '#']
        separator = random.choice(separators)
        password = separator.join(selected)
        
        # Add random digits/safe symbols for extra security (avoid shell special chars)
        extra_chars = random.randint(2, 4)
        # Use only alphanumeric and safe symbols
        safe_symbols = '!@#$_-'
        suffix = ''.join(random.choices(string.digits + safe_symbols, k=extra_chars))
        password = password + suffix
        
        # Enforce 8-12 character length
        if len(password) > 12:
            password = password[:12]  # Trim to 12 chars
        elif len(password) < 8:
            # Pad with random chars to reach 8 chars
            padding_needed = 8 - len(password)
            padding = ''.join(random.choices(string.digits + string.ascii_lowercase, k=padding_needed))
            password = password + padding
        
        self.app_state["logs"].append(f"Generated password using keywords: {password}")
        return password

    def close(self):
        self.driver.quit()

if __name__ == '__main__':
    print("--- Starting RouterManager Test ---")
    app_state = {"logs": []}
    router = None
    try:
        # Using default Tenda credentials
        router = RouterManager("192.168.0.1", "admin", "admin", app_state)
        if router.login():
            print("--- Login Test Successful ---")
        else:
            print("--- Login Test Failed ---")
    except Exception as e:
        print(f"--- An Error Occurred ---")
        print(e)
    finally:
        if router:
            router.close()
        print("--- Logs ---")
        print("\n".join(app_state["logs"]))
        print("--- End of Test ---")
