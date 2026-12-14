<?php declare(strict_types=1);

namespace Flexsyscz\Security\Authorizator\Attributes;

use Attribute;
use BackedEnum;


/**
 * Roles allowed to access a presenter or an action. Access is granted when the user is in at least one of them.
 */
#[Attribute(Attribute::TARGET_CLASS | Attribute::TARGET_METHOD | Attribute::IS_REPEATABLE)]
class AllowedRole
{
	/** @var list<string> */
	public readonly array $roles;


	public function __construct(string|BackedEnum ...$roles)
	{
		$this->roles = array_values(array_map(
			static fn(string|BackedEnum $role): string => $role instanceof BackedEnum ? (string) $role->value : $role,
			$roles,
		));
	}
}
