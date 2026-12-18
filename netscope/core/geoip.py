"""
Handles GeoIP lookups using the MaxMind GeoLite2 database.
"""
import geoip2.database
from geoip2.errors import AddressNotFoundError
import ipaddress
import os

# --- IMPORTANT: Set the path to your GeoIP database file ---
DATABASE_PATH = os.path.join('database', 'GeoLite2-City.mmdb')

class GeoIP:
    def __init__(self):
        self.reader = None
        if not os.path.exists(DATABASE_PATH):
            print(f"[GeoIP Error] Database not found at '{DATABASE_PATH}'")
            print("Please download it from MaxMind and place it in the 'database' folder.")
        else:
            try:
                self.reader = geoip2.database.Reader(DATABASE_PATH)
                print("[GeoIP] Database loaded successfully.")
            except Exception as e:
                print(f"[GeoIP Error] Could not load database: {e}")

    def get_location(self, ip_address: str):
        """
        Looks up the geographic location of a public IP address.
        Returns None for private IPs or if the location is not found.
        """
        if self.reader is None:
            return None

        try:
            # Ignore private/reserved IP addresses
            ip_obj = ipaddress.ip_address(ip_address)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_unspecified:
                return None

            response = self.reader.city(ip_address)
            if response.location.latitude is None or response.location.longitude is None:
                return None
            location = {
                "lat": response.location.latitude,
                "lon": response.location.longitude,
                "city": response.city.name or response.subdivisions.most_specific.name,
                "country": response.country.name,
                "country_code": response.country.iso_code,
            }
            return location
        except (AddressNotFoundError, ValueError):
            return None
        except Exception as e:
            print(f"[GeoIP Error] An unexpected error occurred: {e}")
            return None

# Create a single instance to be used by the application
geoip_lookup = GeoIP()