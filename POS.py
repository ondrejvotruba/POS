import re
from abc import ABC, abstractmethod

class PDU(ABC):
    """Abstraktní třída Protocol Data Unit"""
    
    def __init__(self, payload):
        if type(self) is PDU:
            raise TypeError("Nelze vytvořit instanci abstraktní třídy PDU.")
        self._payload = payload

    @property
    def payload(self):
        return self._payload

    @payload.setter
    def payload(self, val):
        self._payload = val

    @abstractmethod
    def isValid(self):
        """Abstraktní metoda pro validaci jednotky"""
        pass


class EthFrame(PDU):
    """Konkrétní implementace Ethernetového rámce"""

    def __init__(self, dmac, smac, eth_type, payload, fcs=None):

        super().__init__(payload)
        

        if not self.isValidMac(dmac) or not self.isValidMac(smac):
            raise ValueError("Neplatný formát MAC adresy.")
        self._dmac = dmac
        self._smac = smac
        self._type = eth_type
        

        if fcs is None:
            self._fcs = self.calculateFcs()
        else:
            self._fcs = fcs


    @staticmethod
    def isValidMac(mac):
        pattern = r'^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$'
        return bool(re.match(pattern, mac))

    def _recalculateFcs(self):
        """Interní obálka pro aktualizaci FCS při změně atributů"""
        self._fcs = self.calculateFcs()


    def calculateFcs(self):
        """Výpočet kontrolního součtu na základě ASCII hodnot metadat a dat"""

        combined_data = f"{self._dmac}{self._smac}{self._type}{self.payload}"

        return sum(ord(char) for char in combined_data)

    def isValid(self):
        """Porovná uložené FCS s aktuálně vypočítaným"""
        return self._fcs == self.calculateFcs()

    def corruptData(self):
        """Úmyslné poškození dat bez přepočítání FCS (pro testování)"""
        self._payload = "!!! DATA CORRUPTED DURING TRANSMISSION !!!"
        self._fcs = 999999  

    @property
    def dmac(self): return self._dmac

    @dmac.setter
    def dmac(self, val):
        if self.isValidMac(val):
            self._dmac = val
            self._recalculateFcs()

    @property
    def smac(self): return self._smac

    @smac.setter
    def smac(self, val):
        if self.isValidMac(val):
            self._smac = val
            self._recalculateFcs()

    @property
    def type(self): return self._type

    @type.setter
    def type(self, val):
        self._type = val
        self._recalculateFcs()

    @PDU.payload.setter
    def payload(self, val):
        """Override setteru z rodiče pro automatický re-hash"""
        self._payload = val
        self._recalculateFcs()

    @property
    def fcs(self):
        return self._fcs


    def __str__(self):
        status = "OK" if self.isValid() else "CORRUPTED"
        return (f"[EthFrame] SRC: {self._smac} | DST: {self._dmac} | "
                f"TYPE: {hex(self._type)} | FCS: {self._fcs} | STATUS: {status} | "
                f"PAYLOAD: {self.payload}")


if __name__ == "__main__":
    try:

        frame = EthFrame("AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66", 0x0800, "Hello Network!")
        print(frame)
        print(f"Je rámec validní? {frame.isValid()}")


        frame.payload = "Updated data"
        print(f"\nPo změně dat: {frame}")
        print(f"Je rámec stále validní? {frame.isValid()}")


        frame.corruptData()
        print(f"\nPo útoku/chybě: {frame}")
        print(f"Je rámec validní? {frame.isValid()}")

    except Exception as e:
        print(f"Chyba: {e}")