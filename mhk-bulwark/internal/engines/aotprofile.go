package engines

func aotHashVersion(hash string) (string, bool) {
	switch hash {
	case "1441d6b13b8623fa7fbf61433abebd31", "a0cb0c928b23bc17a26e062b351dc44d", "ded6ef11c73fdc638d6ff6d3ad22a67b":
		return "2.17.6", true
	case "90b56a561f70cd55e972cb49b79b3d8b", "aa64af18e7d086041ac127cc4bc50c5e", "36b0375d284ee2af0d0fffc6e6e48fde", "16ad76edd19b537bf6ea64fdd31977a7":
		return "3.0.5", true
	case "7dbbeeb8ef7b91338640dca3927636de":
		return "3.1.0", true
	case "f71c76320d35b65f1164dbaa6d95fe09":
		return "3.2.5", true
	case "ee1eb666c76a5cb7746faf39d0b97547":
		return "3.3.0", true
	case "d20a1be77c3d3c41b2a5accaee1ce549":
		return "3.4.3", true
	case "80a49c7111088100a233b2ae788e1f48", "cda356e9bae476c70de33809fd92e009":
		return "3.5.0", true
	case "2858c2c0920495f00b9bce9edf6a8cd9", "f956f595844a2f845a55707faaaa51e4":
		return "3.6.2", true
	case "d91c0e6f35f0eb2e44124e8f42aa44a7":
		return "3.7.0", true
	case "830f4f59e7969c70b595182826435c19":
		return "3.8.1", true
	case "97ff04a728735e6b6b098bdf983faaba":
		return "3.9.2", true
	case "1ce86630892e2dca9a8543fdb8ed8e22":
		return "3.10.7", true
	case "78da37fed6bf1489361a312568249f3f":
		return "3.11.0", true
	case "bf2a89a0870c9457c268c1bc89403fe1", "41be3daaabd524b8aa7423bc24584957", "ace654289f5abc240509fc941453ebc5":
		return "3.12.2", true
	case "0451907c2eaa8467e848c0067bfe8ed4":
		return "3.13.0", true
	case "9cf77f4405212c45daf608e1cd646852", "659a72e41e3276e882709901c27de33d":
		return "2.14.0", true
	case "f10776149bf76be288def3c2ca73bdc1", "24d9d411c2f90c8fbe8907f99e89d4b0", "adf563436d12ba0d50ea5beb7f3be1bb":
		return "2.15.0", true
	case "d56742caf7b3b3f4bd2df93a9bbb5503", "3318fe66091c0ffbb64faec39976cb7d":
		return "2.16.0", true
	case "b0e899ec5a90e4661501f0b69e9dd70f", "b6d0a1f034d158b0d37b51d559379697", "8e50e448b241be23b9e990094f4dca39", "6a9b5a03a7e784a4558b10c769f188d9":
		return "2.18.0", true
	case "adb4292f3ec25074ca70abcd2d5c7251", "501ef5cbd64ca70b6b42672346af6a8a":
		return "2.19.0", true
	case "8ee4ef7a67df9845fba331734198a953":
		return "2.10.0", true
	case "5b97292b25f0a715613b7a28e0734f77":
		return "2.12.0", true
	case "e4a09dbf2bb120fe4674e0576617a0dc", "34f6eec64e9371856eaaa278ccf56538", "7a5b240780941844bae88eca5dbaa7b8":
		return "2.13.0", true
	default:
		return "", false
	}
}
